use axum::http::HeaderMap;

#[derive(Clone)]
pub struct AuthConfig {
    pub token: String,
    pub port: u16,
}

impl AuthConfig {
    pub fn validate_origin(&self, headers: &HeaderMap) -> bool {
        let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) else {
            // Non-browser local clients (e.g. curl/CLI with Bearer token) omit Origin.
            return true;
        };
        let allowed_ip = format!("http://127.0.0.1:{}", self.port);
        let allowed_local = format!("http://localhost:{}", self.port);
        origin == allowed_ip || origin == allowed_local
    }

    pub fn validate_token(&self, headers: &HeaderMap, query_token: Option<&str>) -> bool {
        if let Some(q) = query_token {
            if constant_time_eq(q.as_bytes(), self.token.as_bytes()) {
                return true;
            }
        }
        if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
            if let Some(bearer) = auth.strip_prefix("Bearer ") {
                if constant_time_eq(bearer.trim().as_bytes(), self.token.as_bytes()) {
                    return true;
                }
            }
        }
        if let Some(hdr) = headers.get("x-auth-token").and_then(|v| v.to_str().ok()) {
            if constant_time_eq(hdr.trim().as_bytes(), self.token.as_bytes()) {
                return true;
            }
        }
        false
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
