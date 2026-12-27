//! Host-only namespace for the mobile REGISTER controls and signed gateway requests.
//! Select exactly one namespace at process start. Never infer it from a request.
use std::sync::LazyLock;

pub struct Names {
    prefix: String,
    pub wake: String,
    pub decline: String,
    pub revoke: String,
    pub timestamp: String,
    pub nonce: String,
    pub signature: String,
}

impl Names {
    fn new(namespace: &str) -> Option<Self> {
        if !(1..=32).contains(&namespace.len())
            || !namespace.bytes().all(|c| c.is_ascii_alphanumeric())
        {
            return None;
        }
        let prefix = format!("X-{namespace}-");
        Some(Self {
            wake: format!("{prefix}Push-Wake"),
            decline: format!("{prefix}Push-Decline"),
            revoke: format!("{prefix}Push-Revoke"),
            timestamp: format!("{prefix}Timestamp"),
            nonce: format!("{prefix}Nonce"),
            signature: format!("{prefix}Signature"),
            prefix: prefix.to_ascii_lowercase(),
        })
    }

    pub(super) fn accepts_control(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case(&self.wake)
            || name.eq_ignore_ascii_case(&self.decline)
            || name.eq_ignore_ascii_case(&self.revoke)
    }
}

pub fn configured() -> Option<&'static Names> {
    static HEADERS: LazyLock<Option<Names>> =
        LazyLock::new(|| match std::env::var("KSIP_PUSH_HEADER_NAMESPACE") {
            Ok(value) => Names::new(&value),
            Err(std::env::VarError::NotPresent) => Names::new("Ksip"),
            Err(_) => None,
        });
    HEADERS.as_ref()
}

pub(super) fn control(name: &str) -> bool {
    name.as_bytes()
        .get(..2)
        .is_some_and(|start| start.eq_ignore_ascii_case(b"x-"))
        && ["-push-wake", "-push-decline", "-push-revoke"]
            .iter()
            .any(|suffix| {
                name.as_bytes()
                    .get(name.len().saturating_sub(suffix.len())..)
                    .is_some_and(|end| end.eq_ignore_ascii_case(suffix.as_bytes()))
            })
}

pub(crate) fn private(lower: &str) -> bool {
    lower.starts_with("x-")
        && (lower.starts_with("x-ksip-")
            || lower.contains("-push-")
            || lower.ends_with("-secret")
            || configured().is_none_or(|names| lower.starts_with(&names.prefix)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_bounded_namespace_can_control_a_registration() {
        for invalid in ["", "a-b", "bad name", "bad\r\nX", "é", &"a".repeat(33)] {
            assert!(Names::new(invalid).is_none());
        }
        let names = Names::new("Edge2").unwrap();
        assert_eq!(names.signature, "X-Edge2-Signature");
        assert_eq!(names.nonce, "X-Edge2-Nonce");
        assert_eq!(names.timestamp, "X-Edge2-Timestamp");
        assert!(names.accepts_control("x-EDGE2-push-wake"));
        assert!(!names.accepts_control("X-Unrelated-Push-Wake"));
        assert!(control("X-Unrelated-Push-Wake"));
        assert!(private("x-unrelated-push-wake"));
        assert!(private("x-ksip-secret"));
        assert!(!private("contact"));
    }
}
