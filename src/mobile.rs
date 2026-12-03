use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const MOBILE_TOKEN_PREFIX: &str = "gms_";
pub const MOBILE_STORED_PREFIX: &str = "mobile:";
const MOBILE_TOKEN_SECRET_LEN: usize = 43;
const MOBILE_STORED_HASH_LEN: usize = MOBILE_STORED_PREFIX.len() + 43;

/// Hashes a native mobile bearer token (`gms_...`) identically to Better Auth mobile sessions:
/// `"mobile:" + base64url_no_pad(SHA-256(utf8(raw)))`.
pub fn hash_better_auth_mobile_token(raw: &str) -> String {
    format!(
        "{MOBILE_STORED_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(Sha256::digest(raw.as_bytes()))
    )
}

/// Verifies a raw mobile bearer token against a stored `mobile:<base64url-sha256>` hash in
/// constant time.
pub fn verify_better_auth_mobile_token(raw: &str, stored_hash: &str) -> bool {
    if raw.is_empty()
        || stored_hash.len() != MOBILE_STORED_HASH_LEN
        || !stored_hash.starts_with(MOBILE_STORED_PREFIX)
    {
        return false;
    }
    let computed = hash_better_auth_mobile_token(raw);
    bool::from(computed.as_bytes().ct_eq(stored_hash.as_bytes()))
}

/// Extracts a well-formed `gms_<43-base64url-chars>` bearer token from an `Authorization` header.
///
/// Safe on arbitrary UTF-8 input (never slices mid-codepoint) and trims HTTP optional whitespace
/// (`SP` / `HTAB`) only.
pub fn parse_mobile_bearer(authorization: &str) -> Option<&str> {
    let trimmed = authorization.trim_matches(|c| matches!(c, ' ' | '\t'));
    let prefix = trimmed.get(..7)?;
    if !prefix.eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let token = trimmed
        .get(7..)?
        .trim_matches(|c| matches!(c, ' ' | '\t'));
    let suffix = token.strip_prefix(MOBILE_TOKEN_PREFIX)?;
    if suffix.len() != MOBILE_TOKEN_SECRET_LEN {
        return None;
    }
    if !suffix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(token)
}
