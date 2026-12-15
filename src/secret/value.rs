//! A secret value that cannot be printed, serialised or compared by accident.
//!
//! Everything in this module exists to make one mistake impossible: putting a
//! credential into a log line, an audit leaf, a `--json` dump or a `{:?}` of
//! session state. The type has no `Serialize`, its `Debug` and `Display` print a
//! fixed marker, and its bytes are zeroed when it is dropped.
//!
//! `SecretValue` is not a safety boundary against code that *means* to read the
//! value: [`SecretValue::expose`] exists because the supervisor has to hand the
//! value to a sidecar's environment. It is a boundary against the accident, which
//! is the failure mode this project actually meets — a `{:?}` added in a
//! refusal message, a struct logged at debug level, a field added to an audit
//! leaf by someone who did not know what it held.

use std::fmt;

use sha2::{Digest, Sha256};

/// A credential value, held in memory only as long as its consumer needs it.
///
/// Deliberately not `Clone`: every copy is another buffer that has to be zeroed
/// and another chance for one of them to survive. Callers that need two uses
/// re-read the store.
pub struct SecretValue(String);

impl SecretValue {
    /// Wrap a value read from the store or typed by the operator.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The value itself. The ONLY way to read it.
    ///
    /// Every caller is a boundary that has already decided the value belongs on
    /// the other side: a sidecar's environment, a comparison against a stored
    /// copy. Nothing in this module calls it for logging.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether `candidate` equals the value, without short-circuiting on the
    /// first differing byte.
    ///
    /// Test-only today. It exists so the tests never reach for `expose() == x`:
    /// that is the form a future caller copies, and it leaks the matching prefix
    /// through timing. Length is compared directly — a secret's length is not the
    /// part worth protecting, and pretending otherwise would invite this to be
    /// used where a plain comparison is clearer.
    #[cfg(test)]
    pub fn matches(&self, candidate: &str) -> bool {
        let a = self.0.as_bytes();
        let b = candidate.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b) {
            diff |= x ^ y;
        }
        diff == 0
    }

    /// Eight hex characters derived from the value: enough for an operator to
    /// tell two secrets apart in a listing, useless for recovering the value.
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(self.0.as_bytes());
        digest[..4].iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Zero the bytes, then drop the allocation.
    ///
    /// The writes are volatile so the optimiser cannot treat the buffer as dead
    /// and elide the zeroing immediately before `free`. This is the same
    /// guarantee `zeroize` provides; the dependency is already in the tree for
    /// the signing key, and a four-line loop does not need it imported here.
    fn wipe(&mut self) {
        // SAFETY: `as_bytes_mut` requires the buffer to stay valid UTF-8. A run
        // of NUL bytes is valid UTF-8, and the string is emptied on the next
        // line, so no caller can observe a partly-wiped value.
        unsafe {
            for byte in self.0.as_bytes_mut() {
                std::ptr::write_volatile(byte, 0);
            }
        }
        self.0.clear();
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Redacted on purpose: a `{:?}` of anything holding a `SecretValue` must not
/// put the value in a log line. This is the whole point of the type.
impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue(<redacted>)")
    }
}

/// Redacted for the same reason as `Debug`: `to_string()` and `format!("{}")`
/// are just as easy to reach for by accident.
impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALUE: &str = "s3cr3t-value-0123456789";

    #[test]
    fn debug_and_display_never_contain_the_value() {
        let secret = SecretValue::new(VALUE);
        let debug = format!("{secret:?}");
        let display = format!("{secret}");
        assert!(
            !debug.contains(VALUE) && !debug.contains("s3cr3t"),
            "Debug leaked the value: {debug}"
        );
        assert!(!display.contains(VALUE), "Display leaked the value: {display}");
        assert_eq!(debug, "SecretValue(<redacted>)");
        assert_eq!(display, "<redacted>");
    }

    /// The shape a leak actually takes: the secret inside a larger structure.
    #[test]
    fn a_derived_debug_of_a_struct_holding_the_value_is_redacted() {
        #[derive(Debug)]
        struct Spawn {
            mount: String,
            token: SecretValue,
        }
        let spawn = Spawn {
            mount: "jira".into(),
            token: SecretValue::new(VALUE),
        };
        let rendered = format!("{spawn:?}");
        assert_eq!(spawn.mount, "jira");
        assert!(spawn.token.matches(VALUE));
        assert!(rendered.contains("jira"));
        assert!(!rendered.contains("s3cr3t"), "a nested Debug leaked: {rendered}");
    }

    #[test]
    fn the_value_is_readable_only_through_expose() {
        let secret = SecretValue::new(VALUE);
        assert_eq!(secret.expose(), VALUE);
        assert!(secret.matches(VALUE));
        assert!(!secret.matches("s3cr3t-value"));
        assert!(!secret.matches("s3cr3t-value-0123456789 "));
    }

    #[test]
    fn the_fingerprint_is_stable_short_and_not_the_value() {
        let a = SecretValue::new(VALUE);
        let b = SecretValue::new(VALUE);
        let c = SecretValue::new("another-value");
        assert_eq!(a.fingerprint(), b.fingerprint());
        assert_ne!(a.fingerprint(), c.fingerprint());
        assert_eq!(a.fingerprint().len(), 8);
        assert!(a.fingerprint().bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(!a.fingerprint().contains("s3cr3t"));
    }

    /// The value is gone from the buffer once the value is dropped. This reads
    /// memory the value no longer owns, which is only sound because the
    /// allocation is still ours: `String` hands back the pointer and capacity,
    /// and `wipe` did not reallocate.
    #[test]
    fn dropping_the_value_zeroes_its_bytes() {
        let mut secret = SecretValue::new(VALUE.to_string());
        let ptr = secret.0.as_ptr();
        let len = secret.0.len();
        secret.wipe();
        // SAFETY: same allocation, same length, still inside the `String` that
        // `secret` owns; we only read bytes this test wrote a moment ago.
        let after = unsafe { std::slice::from_raw_parts(ptr, len) };
        assert!(
            after.iter().all(|b| *b == 0),
            "the value survived the wipe: {after:?}"
        );
    }
}
