//! Active Directory (LDAP) authentication.
//!
//! The app's own `users` table (VoIPmonitor's own) stays the source of
//! truth for **who may use the app and with which permissions**. AD is
//! only the second factor in the "is this password correct?" question:
//! a successful AD bind maps onto a local user row, and that row's
//! `is_admin` / `can_cdr` / `can_pcap` bits decide what the operator
//! can do. Blocking a user locally therefore also blocks their AD
//! login, and an AD group can be used as the admission gate for
//! accounts that have no local row yet.
//!
//! ## The flow
//!
//! 1. Bind as the **service account** (`AD_BIND_DN`). AD refuses
//!    anonymous searches, so a search always needs a bind first.
//! 2. Search the base DN for the user, using `AD_USER_FILTER` with the
//!    submitted username substituted (and LDAP-escaped) into it. When
//!    `AD_GROUP_DN` is set, the filter also requires membership of
//!    that group -- via `LDAP_MATCHING_RULE_IN_CHAIN`, so nested
//!    groups work too.
//! 3. Bind **as the user** with the submitted password. That bind is
//!    the actual authentication; the search only finds the DN.
//! 4. Map the AD user onto a local `users` row (see
//!    `crate::users::find_or_provision_for_ad`).
//!
//! ## Security notes
//!
//! * The username is escaped per RFC 4515 before it goes into the
//!   filter -- an unescaped `*)(uid=*` would otherwise be an LDAP
//!   injection.
//! * An empty password is rejected before any bind: an LDAP simple
//!   bind with an empty password is an *unauthenticated* bind and
//!   succeeds, which would hand out a session to anybody.
//! * Every failure path returns the same error to the caller, so the
//!   login page cannot be used to enumerate AD accounts.
//! * TLS is the default. `ldaps://` is preferred; plain `ldap://` is
//!   upgraded with StartTLS unless the operator explicitly opts out.

use std::time::Duration;

use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};

/// OID of `LDAP_MATCHING_RULE_IN_CHAIN` (1.2.840.113556.1.4.1941).
/// AD-specific: it makes `memberOf` match transitively, so a user in
/// a nested sub-group of the required group still passes.
const MATCHING_RULE_IN_CHAIN: &str = "1.2.840.113556.1.4.1941";

/// `userAccountControl` bit that marks the account as disabled.
const ACCOUNT_DISABLED: u32 = 0x0002;

/// Default search filter. `sAMAccountName` is the login name in AD.
const DEFAULT_USER_FILTER: &str = "(&(objectClass=user)(sAMAccountName={username}))";

/// Default attribute holding the login name.
const DEFAULT_USERNAME_ATTR: &str = "sAMAccountName";

/// Connection + search settings for the AD login.
///
/// Built from the environment by [`AdConfig::from_env`]. `None`
/// (i.e. no `AD_URL`) means AD is disabled and only the local
/// `users` table is consulted.
#[derive(Debug, Clone)]
pub struct AdConfig {
    /// `ldaps://host:636` or `ldap://host:389`.
    pub url: String,
    /// Search root, e.g. `DC=example,DC=com`.
    pub base_dn: String,
    /// Service account used for the search bind.
    pub bind_dn: String,
    /// Service account password.
    pub bind_password: String,
    /// Search filter; must contain the literal `{username}`.
    pub user_filter: String,
    /// Attribute that holds the login name.
    pub username_attr: String,
    /// When set, only members of this group may log in.
    pub group_dn: Option<String>,
    /// The AD DNS domain, e.g. `example.com`. Used to accept the
    /// `user@example.com` spelling of a login name.
    pub domain: Option<String>,
    /// Upgrade a plain `ldap://` connection with StartTLS.
    pub start_tls: bool,
    /// Skip certificate verification. Lab use only.
    pub no_tls_verify: bool,
    /// Create a local `users` row for an AD user that has none.
    pub auto_provision: bool,
    /// Permissions given to a freshly provisioned user.
    pub provision_is_admin: bool,
    pub provision_can_cdr: bool,
    pub provision_can_pcap: bool,
    /// Per-operation timeout, in seconds.
    pub timeout_secs: u64,
}

/// An AD user that authenticated successfully.
#[derive(Debug, Clone)]
pub struct AdUser {
    /// The user's distinguished name.
    pub dn: String,
    /// The login name as AD reports it.
    pub username: String,
    /// `displayName`, when present.
    pub display_name: Option<String>,
    /// `mail`, when present.
    pub email: Option<String>,
    /// `memberOf` -- the groups AD reports for this user.
    pub groups: Vec<String>,
}

/// Why an AD login did not succeed. Every variant is reported to the
/// operator as the same "invalid credentials" message; the detail is
/// for the server log only.
#[derive(Debug)]
pub enum AdError {
    /// Could not reach the DC / open the connection.
    Connect(String),
    /// The service account bind was rejected.
    ServiceBind(String),
    /// The search itself failed.
    Search(String),
    /// No such user (or not a member of the required group).
    NotFound,
    /// The account exists but is disabled in AD.
    Disabled,
    /// The user's own bind was rejected -- wrong password, locked out.
    BadPassword,
    /// Transport-level problem mid-conversation.
    Protocol(String),
}

impl std::fmt::Display for AdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdError::Connect(m) => write!(f, "cannot reach the directory server: {m}"),
            AdError::ServiceBind(m) => write!(f, "service account bind failed: {m}"),
            AdError::Search(m) => write!(f, "search failed: {m}"),
            AdError::NotFound => write!(f, "no such user"),
            AdError::Disabled => write!(f, "account disabled"),
            AdError::BadPassword => write!(f, "invalid credentials"),
            AdError::Protocol(m) => write!(f, "protocol error: {m}"),
        }
    }
}

/// Escape a value for use inside an LDAP filter (RFC 4515).
///
/// `*`, `(`, `)`, `\` and NUL have to be escaped as `\XX`; everything
/// else is literal. Without this, a username of `*)(objectClass=*`
/// would rewrite the filter.
pub fn escape_filter_value(value: &str) -> String {
    ldap3::ldap_escape(value).into_owned()
}

/// Reduce the submitted login name to the bare AD account name.
///
/// Accepts the two spellings people actually type:
///   * `DOMAIN\user`  -> `user`
///   * `user@domain`  -> `user` (only when the suffix matches the
///     configured `AD_DOMAIN`, so a name that legitimately contains
///     an `@` is not mangled)
pub fn normalize_username(raw: &str, domain: Option<&str>) -> String {
    let mut s = raw.trim();
    if let Some((_dom, rest)) = s.rsplit_once('\\') {
        s = rest;
    }
    if let Some((local, suffix)) = s.rsplit_once('@') {
        if let Some(d) = domain {
            if d.trim().eq_ignore_ascii_case(suffix.trim()) {
                s = local;
            }
        }
    }
    s.trim().to_string()
}

/// Build the search filter for one user.
///
/// The configured filter gets the escaped username substituted into its
/// `{username}` placeholder. When a group is required, an extra
/// `memberOf` clause is appended -- using the in-chain matching rule
/// so nested groups count.
pub fn build_user_filter(cfg: &AdConfig, username: &str) -> String {
    let escaped = escape_filter_value(username);
    let mut filter = cfg.user_filter.replace("{username}", &escaped);
    if let Some(group) = cfg
        .group_dn
        .as_deref()
        .map(str::trim)
        .filter(|g| !g.is_empty())
    {
        let g = escape_filter_value(group);
        filter = format!("(&{filter}(memberOf:{MATCHING_RULE_IN_CHAIN}:{g}))");
    }
    filter
}

/// First value of an attribute, if the entry has one.
fn first_attr(entry: &SearchEntry, name: &str) -> Option<String> {
    entry
        .attrs
        .get(name)
        .and_then(|values| values.first())
        .cloned()
        .filter(|v| !v.is_empty())
}

/// Authenticate one username + password against the directory.
pub async fn authenticate(
    cfg: &AdConfig,
    username: &str,
    password: &str,
) -> Result<AdUser, AdError> {
    // An LDAP simple bind with an empty password is an
    // *unauthenticated* bind and succeeds -- that would give anybody a
    // session. Refuse before we even touch the network.
    if password.is_empty() {
        return Err(AdError::BadPassword);
    }

    let login = normalize_username(username, cfg.domain.as_deref());
    if login.is_empty() {
        return Err(AdError::NotFound);
    }

    let settings = LdapConnSettings::new()
        .set_starttls(cfg.start_tls)
        .set_no_tls_verify(cfg.no_tls_verify)
        .set_conn_timeout(Duration::from_secs(cfg.timeout_secs));
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &cfg.url)
        .await
        .map_err(|e| AdError::Connect(e.to_string()))?;
    ldap3::drive!(conn);

    // 1. Service-account bind -- AD refuses anonymous searches.
    let bind = ldap
        .simple_bind(&cfg.bind_dn, &cfg.bind_password)
        .await
        .map_err(|e| AdError::ServiceBind(e.to_string()))?;
    if bind.success().is_err() {
        return Err(AdError::ServiceBind(
            "the directory server rejected the service account".into(),
        ));
    }

    // 2. Find the user.
    let filter = build_user_filter(cfg, &login);
    let mut attrs: Vec<String> = vec![
        cfg.username_attr.clone(),
        "displayName".to_string(),
        "mail".to_string(),
        "memberOf".to_string(),
        "userAccountControl".to_string(),
    ];
    attrs.dedup();
    let (raw_entries, _ldap_result) = ldap
        .search(&cfg.base_dn, Scope::Subtree, &filter, &attrs[..])
        .await
        .map_err(|e| AdError::Search(e.to_string()))?
        .success()
        .map_err(|e| AdError::Search(e.to_string()))?;
    let Some(raw) = raw_entries.first() else {
        return Err(AdError::NotFound);
    };
    // `SearchEntry::construct` panics on a malformed BER structure.
    // A directory server is not supposed to send one, but a broken or
    // hostile one should not be able to take the request task down
    // with it -- one failed login, not a panic.
    let entry = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        SearchEntry::construct(raw.clone())
    })) {
        Ok(e) => e,
        Err(_) => {
            return Err(AdError::Search(
                "the directory server returned a malformed entry".into(),
            ))
        }
    };

    // A disabled account must not be able to log in even if the bind
    // somehow succeeds.
    let disabled = entry
        .attrs
        .get("userAccountControl")
        .and_then(|v| v.first())
        .and_then(|v| v.parse::<u32>().ok())
        .map(|uac| uac & ACCOUNT_DISABLED != 0)
        .unwrap_or(false);
    if disabled {
        return Err(AdError::Disabled);
    }

    let dn = entry.dn.clone();
    let ad_username = first_attr(&entry, &cfg.username_attr).unwrap_or_else(|| login.clone());
    let display_name = first_attr(&entry, "displayName");
    let email = first_attr(&entry, "mail");
    let groups = entry.attrs.get("memberOf").cloned().unwrap_or_default();

    // 3. The real test: bind as the user with the submitted password.
    match ldap.simple_bind(&dn, password).await {
        Ok(result) => {
            if result.success().is_err() {
                return Err(AdError::BadPassword);
            }
        }
        Err(e) => {
            // AD reports a locked-out or disabled account as a bind
            // failure too; the transport error is logged but the
            // caller sees the same "invalid credentials".
            tracing::debug!(error = %e, "AD user bind failed");
            return Err(AdError::BadPassword);
        }
    }

    Ok(AdUser {
        dn,
        username: ad_username,
        display_name,
        email,
        groups,
    })
}

fn env_bool(name: &str, default: bool) -> bool {
    match std::env::var(name) {
        Ok(v) => {
            let v = v.trim().to_ascii_lowercase();
            matches!(v.as_str(), "1" | "true" | "yes" | "on")
        }
        Err(_) => default,
    }
}

impl AdConfig {
    /// Build the AD configuration from the environment.
    ///
    /// Returns `Ok(None)` when AD is not configured (`AD_URL` unset) --
    /// that is the normal case and the app then only uses its local
    /// `users` table.
    ///
    /// A *misconfigured* AD is an error, not a silent "disabled": an
    /// operator who set `AD_URL` expects directory logins to work, and
    /// quietly falling back to local-only auth would hide that.
    pub fn from_env() -> Result<Option<Self>, String> {
        let Some(url) = std::env::var("AD_URL").ok().filter(|v| !v.trim().is_empty()) else {
            return Ok(None);
        };
        let url = url.trim().to_string();

        if !url.starts_with("ldap://") && !url.starts_with("ldaps://") {
            return Err(format!(
                "AD_URL must start with ldap:// or ldaps:// (got {url:?})"
            ));
        }

        let base_dn = required_env("AD_BASE_DN")?;
        let bind_dn = required_env("AD_BIND_DN")?;
        let bind_password = required_env("AD_BIND_PASSWORD")?;

        let user_filter = std::env::var("AD_USER_FILTER")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_USER_FILTER.to_string());
        if !user_filter.contains("{username}") {
            return Err(
                "AD_USER_FILTER must contain the {username} placeholder".to_string()
            );
        }

        let username_attr = std::env::var("AD_USERNAME_ATTR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_USERNAME_ATTR.to_string());

        let start_tls = env_bool("AD_START_TLS", true);
        let allow_insecure = env_bool("AD_ALLOW_INSECURE", false);
        if url.starts_with("ldap://") && !start_tls && !allow_insecure {
            return Err(
                "AD_URL uses plain ldap:// without StartTLS. Use ldaps://, keep \
                 AD_START_TLS=yes, or set AD_ALLOW_INSECURE=yes to accept \
                 cleartext credentials."
                    .to_string(),
            );
        }

        let no_tls_verify = env_bool("AD_NO_TLS_VERIFY", false);
        if no_tls_verify {
            tracing::warn!(
                "AD_NO_TLS_VERIFY is on -- the directory certificate is not \
                 checked. Only acceptable for a lab."
            );
        }

        Ok(Some(AdConfig {
            url,
            base_dn,
            bind_dn,
            bind_password,
            user_filter,
            username_attr,
            group_dn: std::env::var("AD_GROUP_DN")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            domain: std::env::var("AD_DOMAIN")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            start_tls,
            no_tls_verify,
            auto_provision: env_bool("AD_AUTO_PROVISION", true),
            provision_is_admin: env_bool("AD_PROVISION_IS_ADMIN", false),
            provision_can_cdr: env_bool("AD_PROVISION_CAN_CDR", true),
            provision_can_pcap: env_bool("AD_PROVISION_CAN_PCAP", true),
            timeout_secs: std::env::var("AD_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(10),
        }))
    }
}

fn required_env(name: &str) -> Result<String, String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("{name} must be set when AD_URL is set"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> AdConfig {
        AdConfig {
            url: "ldaps://dc.example.com:636".into(),
            base_dn: "DC=example,DC=com".into(),
            bind_dn: "CN=svc,DC=example,DC=com".into(),
            bind_password: "secret".into(),
            user_filter: DEFAULT_USER_FILTER.into(),
            username_attr: DEFAULT_USERNAME_ATTR.into(),
            group_dn: None,
            domain: None,
            start_tls: true,
            no_tls_verify: false,
            auto_provision: true,
            provision_is_admin: false,
            provision_can_cdr: true,
            provision_can_pcap: true,
            timeout_secs: 10,
        }
    }

    #[test]
    fn filter_escapes_the_injection_characters() {
        assert_eq!(escape_filter_value("bob"), "bob");
        assert_eq!(escape_filter_value("a*b"), "a\\2ab");
        assert_eq!(escape_filter_value("a(b)c"), "a\\28b\\29c");
        assert_eq!(escape_filter_value("a\\b"), "a\\5cb");
        // The classic injection attempt comes out harmless.
        assert_eq!(
            escape_filter_value("*)(uid=*"),
            "\\2a\\29\\28uid=\\2a"
        );
    }

    #[test]
    fn filter_substitutes_the_username() {
        let f = build_user_filter(&cfg(), "alice");
        assert_eq!(
            f,
            "(&(objectClass=user)(sAMAccountName=alice))"
        );
        // A hostile username cannot break out of the filter.
        let f = build_user_filter(&cfg(), "*)(objectClass=*");
        assert!(f.contains("sAMAccountName=\\2a\\29\\28objectClass=\\2a"));
        assert!(!f.contains(")(objectClass=*)"));
    }

    #[test]
    fn filter_adds_the_group_clause_when_configured() {
        let mut c = cfg();
        c.group_dn = Some("CN=VoIP Users,DC=example,DC=com".into());
        let f = build_user_filter(&c, "alice");
        assert!(f.contains("memberOf:1.2.840.113556.1.4.1941:"));
        assert!(f.contains("CN=VoIP Users"));
        // Still a single top-level AND.
        assert!(f.starts_with("(&"));
    }

    #[test]
    fn an_empty_group_dn_adds_no_clause() {
        let mut c = cfg();
        c.group_dn = Some("   ".into());
        let f = build_user_filter(&c, "alice");
        assert!(!f.contains("memberOf"));
    }

    #[test]
    fn usernames_are_normalized() {
        assert_eq!(normalize_username("alice", None), "alice");
        assert_eq!(normalize_username("  alice  ", None), "alice");
        assert_eq!(normalize_username("CORP\\alice", None), "alice");
        assert_eq!(
            normalize_username("alice@example.com", Some("example.com")),
            "alice"
        );
        assert_eq!(
            normalize_username("alice@EXAMPLE.COM", Some("example.com")),
            "alice"
        );
        // A different domain is left alone -- the name might
        // legitimately contain an '@'.
        assert_eq!(
            normalize_username("alice@other.com", Some("example.com")),
            "alice@other.com"
        );
        // No domain configured -> leave the '@' alone too.
        assert_eq!(
            normalize_username("alice@example.com", None),
            "alice@example.com"
        );
    }

    #[test]
    fn an_empty_password_is_rejected_without_touching_the_network() {
        // The async part needs a runtime, but the guard is the first
        // thing `authenticate` does -- if it ever moved, this test
        // would hang instead of failing fast.
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        let res = rt.block_on(authenticate(&cfg(), "alice", ""));
        assert!(matches!(res, Err(AdError::BadPassword)));
    }
}
