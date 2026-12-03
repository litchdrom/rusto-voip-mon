//! URL path-prefix support.
//!
//! The app can be served under a path prefix — say `/app/` — so it can
//! live behind a reverse proxy on a host that serves other things.
//! Set `BASE_PATH=/app` and every generated URL carries the prefix:
//! links, form actions, asset `href`s, the `fetch()` targets in the
//! page JS, and the `Location:` header of every redirect. The router
//! answers only under the prefix, so the bare `/login` on the proxy's
//! host is not a second, broken copy of the app.
//!
//! The proxy may either strip the prefix before forwarding
//! (`ProxyPass /app/ http://127.0.0.1:8080/`) or pass it through
//! (`ProxyPass /app http://127.0.0.1:8080/app`). Both work: the
//! prefix is a startup constant, not something inferred per request.

/// Normalized URL prefix.
///
/// The empty string means "served at the root of its host". Otherwise
/// it is a leading-slash, no-trailing-slash prefix like `"/app"`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BasePath(String);

impl BasePath {
    /// Parse a user-supplied prefix.
    ///
    /// Normalizes away the things operators get wrong: a missing
    /// leading slash, a trailing slash, surrounding whitespace, and
    /// the "root" spellings `""` / `"/"` — all of which mean "no
    /// prefix", not "the root directory".
    pub fn parse(raw: &str) -> Self {
        let t = raw.trim();
        if t.is_empty() || t == "/" {
            return Self(String::new());
        }
        let mut s = t.trim_end_matches('/').to_string();
        if !s.starts_with('/') {
            s.insert(0, '/');
        }
        Self(s)
    }

    /// The prefix as it should be concatenated in front of an
    /// absolute path: `""` at the root, `"/app"` otherwise. Never has
    /// a trailing slash.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// True when the app is served at the root of its host.
    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// Prefix an absolute path.
    ///
    /// * `join("/login")` → `"/app/login"` (or `"/login"` at the root)
    /// * `join("/")` → `"/app/"` — the home page keeps its trailing
    ///   slash so the browser resolves relative links against the
    ///   directory rather than the file
    /// * `join("")` → `"/app"` — the bare prefix itself
    pub fn join(&self, path: &str) -> String {
        if self.0.is_empty() {
            return if path.is_empty() {
                "/".to_string()
            } else {
                path.to_string()
            };
        }
        if path.is_empty() {
            return self.0.clone();
        }
        if path == "/" {
            return format!("{}/", self.0);
        }
        format!("{}{}", self.0, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_spellings_all_mean_no_prefix() {
        assert_eq!(BasePath::parse(""), BasePath::default());
        assert_eq!(BasePath::parse("/"), BasePath::default());
        assert_eq!(BasePath::parse("   "), BasePath::default());
        assert_eq!(BasePath::parse(" / "), BasePath::default());
        assert!(BasePath::parse("").is_root());
    }

    #[test]
    fn prefix_is_normalized() {
        // Missing leading slash.
        assert_eq!(BasePath::parse("app").as_str(), "/app");
        // Trailing slash(es).
        assert_eq!(BasePath::parse("/app/").as_str(), "/app");
        assert_eq!(BasePath::parse("/app///").as_str(), "/app");
        // Whitespace.
        assert_eq!(BasePath::parse("  /app  ").as_str(), "/app");
        // Nested prefix.
        assert_eq!(BasePath::parse("/tools/voip").as_str(), "/tools/voip");
    }

    #[test]
    fn join_prefixes_paths() {
        let root = BasePath::parse("");
        assert_eq!(root.join("/login"), "/login");
        assert_eq!(root.join("/"), "/");
        assert_eq!(root.join(""), "/");

        let app = BasePath::parse("/app");
        assert_eq!(app.join("/login"), "/app/login");
        assert_eq!(app.join("/"), "/app/");
        assert_eq!(app.join(""), "/app");
        assert_eq!(
            app.join("/static/css/style.css"),
            "/app/static/css/style.css"
        );
        assert_eq!(app.join("/cdr/123?x=1"), "/app/cdr/123?x=1");
    }

    /// Find absolute URLs in a template that are NOT prefixed with
    /// `{{ base_path }}`.
    ///
    /// The templates are the one place where a new absolute URL can
    /// be added without the compiler noticing: `href="/foo"` renders
    /// fine at the root and only breaks once the app is mounted under
    /// a prefix. Scanning them at test time means a missed prefix
    /// fails the build instead of producing a page with a dead link
    /// behind a reverse proxy.
    ///
    /// The scan looks for `="/` and `('/` — a URL that starts
    /// immediately after a quote. An already-prefixed URL reads
    /// `href="{{ base_path }}/..."`, where the quote is followed by
    /// `{`, so it does not match.
    fn unprefixed_urls(src: &str) -> Vec<String> {
        const MARKER: &str = "{{ base_path }}";
        let mut found = Vec::new();
        for needle in ["=\"/", "('/"] {
            let mut from = 0usize;
            while let Some(rel) = src[from..].find(needle) {
                let at = from + rel;
                if !src[..at].ends_with(MARKER) {
                    let start = at.saturating_sub(40);
                    let end = (at + 40).min(src.len());
                    found.push(format!("...{}...", &src[start..end]));
                }
                from = at + needle.len();
            }
        }
        found
    }

    #[test]
    fn templates_prefix_every_absolute_url() {
        for (name, src) in [
            ("base.html", include_str!("../templates/base.html")),
            ("cdr_list.html", include_str!("../templates/cdr_list.html")),
            ("login.html", include_str!("../templates/login.html")),
            ("users_list.html", include_str!("../templates/users_list.html")),
            ("users_form.html", include_str!("../templates/users_form.html")),
            ("sensors_list.html", include_str!("../templates/sensors_list.html")),
            ("sensors_form.html", include_str!("../templates/sensors_form.html")),
        ] {
            let found = unprefixed_urls(src);
            assert!(
                found.is_empty(),
                "{name}: {} absolute URL(s) are not prefixed with \
                 {{{{ base_path }}}}:\n  {}",
                found.len(),
                found.join("\n  "),
            );
        }
    }

    #[test]
    fn the_guard_would_catch_a_missed_prefix() {
        // Prove the scanner is not vacuous: an unprefixed URL must
        // be reported, and a prefixed one must not.
        let bad = r#"<a href="/cdr/123">x</a>"#;
        assert_eq!(unprefixed_urls(bad).len(), 1);

        let good = r#"<a href="{{ base_path }}/cdr/123">x</a>"#;
        assert!(unprefixed_urls(good).is_empty());

        // A JS call that is not a URL must not trip the scanner.
        let js = r#"document.getElementById('apply-btn')"#;
        assert!(unprefixed_urls(js).is_empty());
    }

    #[test]
    fn join_never_produces_a_double_slash() {
        let app = BasePath::parse("/app");
        assert!(!app.join("/login").contains("//"));
        assert!(!app.join("/").contains("//"));
        let root = BasePath::parse("/");
        assert!(!root.join("/login").contains("//"));
    }
}
