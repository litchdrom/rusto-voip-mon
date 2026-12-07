pub mod ldap;
pub mod password;
pub mod session;
pub mod token;

use sqlx::MySqlPool;

use crate::error::AppResult;
use session::SessionUser;

/// The result of a credential check.
///
/// `Denied` and `NotAuthorised` are deliberately separate: `Denied`
/// means "wrong credentials" and must look identical whether the
/// account is missing, the password is wrong or the directory is
/// unreachable. `NotAuthorised` means the directory accepted the
/// credentials but the account is not allowed to use this app (no
/// local row and auto-provisioning switched off) -- the operator
/// turned that off deliberately, so saying so helps.
#[derive(Debug)]
pub enum AuthOutcome {
    Ok(SessionUser),
    Denied,
    NotAuthorised,
}

/// Authenticate a username + password.
///
/// The local `users` table is consulted first -- it stays the source
/// of truth for *who may use the app and with which permissions* --
/// and the directory is the fallback. A directory login is mapped onto
/// a local row (see `crate::users::find_or_provision_for_ad`), so an
/// operator can still block an AD user, and AD can be used as the
/// admission gate for accounts that have no local row yet.
///
/// Both the browser login form (`POST /login`) and the API token
/// endpoint (`POST /auth/tokens`) go through here, so the rules stay
/// in lockstep.
pub async fn authenticate(
    pool: &MySqlPool,
    ad: Option<&ldap::AdConfig>,
    username: &str,
    password: &str,
) -> AppResult<AuthOutcome> {
    if let Some(v) = password::verify_login(pool, username, password).await? {
        if v.hash_was_legacy_md5 {
            tracing::warn!(
                user_id = v.user.user_id,
                "user is using legacy unsalted-MD5 password hash; consider rotating"
            );
        }
        return Ok(AuthOutcome::Ok(v.user));
    }

    // No directory configured -> the local table was the whole story.
    let Some(ad) = ad else {
        return Ok(AuthOutcome::Denied);
    };

    let ad_user = match ldap::authenticate(ad, username, password).await {
        Ok(u) => u,
        Err(e) => {
            // Every failure looks the same to the caller -- the detail
            // is for the log, not for the login page.
            tracing::info!(username = %username, error = %e, "directory login rejected");
            return Ok(AuthOutcome::Denied);
        }
    };

    match crate::users::map_ad_user(pool, &ad_user, ad).await? {
        crate::users::AdMapping::Mapped(user) => {
            tracing::info!(username = %user.username, "directory login accepted");
            Ok(AuthOutcome::Ok(user))
        }
        crate::users::AdMapping::Blocked => Ok(AuthOutcome::Denied),
        crate::users::AdMapping::NotProvisioned => Ok(AuthOutcome::NotAuthorised),
    }
}
