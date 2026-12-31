use super::types::{BridgeError, BridgeScope};
use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, Method},
    middleware::Next,
    response::Response,
};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use subtle::ConstantTimeEq;

#[derive(Clone)]
pub struct BridgeSecurityContext {
    pub token: Arc<String>,
    pub bound_port: u16,
    pub revision: Arc<AtomicU64>,
}

impl BridgeSecurityContext {
    pub fn current_revision(&self) -> u64 {
        self.revision.load(Ordering::SeqCst)
    }
}

pub async fn enforce_security(
    State(sec): State<BridgeSecurityContext>,
    request: Request,
    next: Next,
) -> Result<Response, BridgeError> {
    let rev = sec.current_revision();
    let headers = request.headers();

    // Rule 3a: Reject any request containing an Origin header (blocks browser CSRF).
    if headers.contains_key(header::ORIGIN) {
        return Err(BridgeError::origin_rejected(rev));
    }

    // Rule 3b: Strict Host header validation against 127.0.0.1:<port> or localhost:<port>.
    if !is_valid_host(headers, sec.bound_port) {
        return Err(BridgeError::host_rejected(rev));
    }

    // Rule 3c: Constant-time Bearer token check on every endpoint.
    if !is_valid_bearer(headers, sec.token.as_bytes()) {
        return Err(BridgeError::unauthorized(rev));
    }

    // Rule 3d: Mutating requests must send Content-Type: application/json.
    if is_mutating_method(request.method()) && !has_json_content_type(headers) {
        return Err(BridgeError::invalid_request(
            "Mutating requests must specify Content-Type: application/json.",
            rev,
        ));
    }

    Ok(next.run(request).await)
}

pub fn require_scope(
    scopes: &[BridgeScope],
    needed: BridgeScope,
    revision: u64,
) -> Result<(), BridgeError> {
    if scopes.contains(&needed) {
        Ok(())
    } else {
        Err(BridgeError::scope_denied(needed, revision))
    }
}

fn single_header<'a>(headers: &'a HeaderMap, name: header::HeaderName) -> Option<&'a str> {
    let mut all = headers.get_all(name).iter();
    let first = all.next()?;
    if all.next().is_some() {
        return None;
    }
    first.to_str().ok()
}

fn is_valid_host(headers: &HeaderMap, bound_port: u16) -> bool {
    let Some(raw) = single_header(headers, header::HOST) else {
        return false;
    };
    let trimmed = raw.trim();
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return false;
    };
    port_str == bound_port.to_string()
        && (host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost"))
}

fn is_valid_bearer(headers: &HeaderMap, expected_token: &[u8]) -> bool {
    let Some(auth) = single_header(headers, header::AUTHORIZATION) else {
        return false;
    };
    let Some(provided) = auth.strip_prefix("Bearer ") else {
        return false;
    };
    use sha2::{Digest, Sha256};
    let provided_hash = Sha256::digest(provided.as_bytes());
    let expected_hash = Sha256::digest(expected_token);
    bool::from(provided_hash.ct_eq(&expected_hash))
}

fn is_mutating_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn has_json_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = single_header(headers, header::CONTENT_TYPE) else {
        return false;
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}
