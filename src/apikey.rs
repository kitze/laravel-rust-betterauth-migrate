use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Length of an unpadded base64url-encoded SHA-256 digest (`ceil(32 * 4 / 3) = 43`).
pub const BETTER_AUTH_API_KEY_HASH_LEN: usize = 43;

/// Returns `true` if `stored_hash` is a canonical unpadded base64url encoding of a 32-byte SHA-256
/// digest (strictly checking trailing base64 padding bits).
pub fn is_canonical_api_key_hash(stored_hash: &str) -> bool {
    if stored_hash.len() != BETTER_AUTH_API_KEY_HASH_LEN {
        return false;
    }
    let Ok(decoded) = URL_SAFE_NO_PAD.decode(stored_hash.as_bytes()) else {
        return false;
    };
    decoded.len() == 32 && URL_SAFE_NO_PAD.encode(&decoded) == stored_hash
}

/// Hashes a raw API key identically to Better Auth's `@better-auth/api-key` `defaultKeyHasher`:
/// `base64url_no_pad(SHA-256(utf8(raw)))`.
pub fn hash_better_auth_api_key(raw: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(raw.as_bytes()))
}

/// Verifies a raw API key against a Better Auth stored hash in constant time.
///
/// Note: This proves key possession only. Callers MUST still enforce key ownership, `enabled`
/// state, `permissions`, `expires_at`, `remaining` quota, revocation, and rate limits.
pub fn verify_better_auth_api_key(raw: &str, stored_hash: &str) -> bool {
    if raw.is_empty() || stored_hash.len() != BETTER_AUTH_API_KEY_HASH_LEN {
        return false;
    }
    let computed = hash_better_auth_api_key(raw);
    bool::from(computed.as_bytes().ct_eq(stored_hash.as_bytes()))
}
