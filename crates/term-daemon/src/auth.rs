use axum::http::HeaderMap;

/// Loopback-only guard. The daemon binds 127.0.0.1 and runs on a controlled
/// local machine, so there is no auth token. What remains is protection
/// against drive-by web pages: a malicious site in the user's browser could
/// otherwise POST to 127.0.0.1 (CSRF) or reach it via DNS rebinding.
#[derive(Clone, Default)]
pub struct AuthConfig;

impl AuthConfig {
    /// Host must be a loopback literal (blocks DNS rebinding, where a public
    /// hostname resolves to 127.0.0.1 but keeps its own Host header).
    /// A missing Host (HTTP/1.0 local clients) is allowed.
    pub fn validate_host(&self, headers: &HeaderMap) -> bool {
        let Some(host) = headers.get("host").and_then(|v| v.to_str().ok()) else {
            return true;
        };
        is_loopback_authority(host.trim())
    }

    /// Origin, when present, must be a loopback http origin (blocks CSRF
    /// from arbitrary web pages). Non-browser local clients (curl/CLI)
    /// omit Origin and are allowed.
    pub fn validate_origin(&self, headers: &HeaderMap) -> bool {
        let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) else {
            return true;
        };
        let Some(authority) = origin.trim().strip_prefix("http://") else {
            return false;
        };
        is_loopback_authority(authority)
    }
}

fn is_loopback_authority(authority: &str) -> bool {
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => authority,
    };
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn loopback_host_and_origin_pass_without_token() {
        let auth = AuthConfig;
        assert!(auth.validate_host(&headers(&[("host", "127.0.0.1:17890")])));
        assert!(auth.validate_host(&headers(&[("host", "localhost:17890")])));
        assert!(auth.validate_host(&headers(&[])));
        assert!(auth.validate_origin(&headers(&[("origin", "http://127.0.0.1:17890")])));
        assert!(auth.validate_origin(&headers(&[("origin", "http://localhost:17890")])));
        assert!(auth.validate_origin(&headers(&[])));
    }

    #[test]
    fn foreign_host_and_origin_rejected() {
        let auth = AuthConfig;
        assert!(!auth.validate_host(&headers(&[("host", "evil.example.com")])));
        assert!(!auth.validate_host(&headers(&[("host", "evil.example.com:17890")])));
        assert!(!auth.validate_origin(&headers(&[("origin", "https://evil.example.com")])));
        assert!(!auth.validate_origin(&headers(&[("origin", "http://127.0.0.1.evil.com:17890")])));
        assert!(!auth.validate_origin(&headers(&[("origin", "null")])));
    }
}
