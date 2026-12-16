//! The owner proof (public #958): the launcher that starts a brain puts a
//! fresh random token in `FREEFALL_OWNER_TOKEN` for the brain and for its own
//! client. The token never crosses the socket: the client sends a fresh nonce
//! and HMAC(token, APP_ROLE + nonce), and the brain answers HMAC(token,
//! BRAIN_ROLE + nonce) in session.created. Only that session may ask for
//! settings a user grants (Drive); a brain started with a token serves no
//! other client. Same scheme as `freefall.server` (Python).

use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const TOKEN_ENV: &str = "FREEFALL_OWNER_TOKEN";
pub const APP_ROLE: &[u8] = b"freefall owner app\n";
pub const BRAIN_ROLE: &[u8] = b"freefall owner brain\n";

/// The token from the environment, removed so nothing this client starts
/// inherits it. Too short counts as none (the brain needs 32 characters).
pub fn take_token() -> Option<String> {
    let token = std::env::var(TOKEN_ENV).ok();
    // SAFETY: called once at startup, before any thread is spawned.
    unsafe { std::env::remove_var(TOKEN_ENV) };
    token.filter(|t| t.len() >= 32)
}

/// 64 hex characters from the OS random source.
pub fn nonce() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| format!("random nonce: {e}"))?;
    Ok(hex(&bytes))
}

pub fn proof(token: &str, role: &[u8], nonce: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(token.as_bytes()).expect("HMAC takes any key length");
    mac.update(role);
    mac.update(nonce.as_bytes());
    hex(&mac.finalize().into_bytes())
}

/// Constant-time check of the brain's answer.
pub fn brain_proved(token: &str, nonce: &str, answer: Option<&str>) -> bool {
    let Some(answer) = answer else { return false };
    let mut mac = Hmac::<Sha256>::new_from_slice(token.as_bytes()).expect("HMAC takes any key length");
    mac.update(BRAIN_ROLE);
    mac.update(nonce.as_bytes());
    match unhex(answer) {
        Some(bytes) => mac.verify_slice(&bytes).is_ok(),
        None => false,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_python_brain() {
        // python3 -c 'import hmac,hashlib; print(hmac.new(b"t"*32, b"freefall owner app\n"+b"n"*32, hashlib.sha256).hexdigest())'
        assert_eq!(
            proof(&"t".repeat(32), APP_ROLE, &"n".repeat(32)),
            "414478ee5e3b3849c5c20943ae231d5df63f434a806eda17eb925f534425b349"
        );
    }

    #[test]
    fn the_brain_must_answer_with_its_own_role() {
        let (t, n) = ("k".repeat(40), nonce().unwrap());
        assert_eq!(n.len(), 64);
        assert!(n.chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(brain_proved(&t, &n, Some(&proof(&t, BRAIN_ROLE, &n))));
        // The app's own proof replayed back is not the brain's.
        assert!(!brain_proved(&t, &n, Some(&proof(&t, APP_ROLE, &n))));
        assert!(!brain_proved(&t, &n, Some(&proof(&"x".repeat(40), BRAIN_ROLE, &n))));
        assert!(!brain_proved(&t, &n, None));
        assert!(!brain_proved(&t, &n, Some("zz")));
    }
}
