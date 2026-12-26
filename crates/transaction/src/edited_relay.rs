//! Native revalidation for the restricted staged relay edit profile.
use ksip_sip::{Message, StartLine};

/// Untrusted guest proposal. It grants no routing or header authority.
#[derive(Clone)]
pub struct StagedRequest(pub Message);
impl std::fmt::Debug for StagedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StagedRequest([redacted])")
    }
}
fn trace(name: &str) -> bool {
    name.eq_ignore_ascii_case("x-policy-trace")
}
fn removed(name: &str) -> bool {
    name.eq_ignore_ascii_case("x-remove")
}
fn fixed(name: &str) -> bool {
    !trace(name) && !removed(name)
}

/// Preserve all non-allowlisted headers in original order; allow a bounded
/// X-Policy-Trace overlay and removal (not insertion/replacement) of X-Remove.
pub(super) fn valid(original: &Message, edited: &Message) -> bool {
    let (
        StartLine::Request {
            method: old_method, ..
        },
        StartLine::Request {
            method: new_method, ..
        },
    ) = (original.start_line(), edited.start_line())
    else {
        return false;
    };
    if old_method != new_method || original.body() != edited.body() {
        return false;
    }
    let original_fixed: Vec<_> = original.headers().filter(|(name, _)| fixed(name)).collect();
    let edited_fixed: Vec<_> = edited.headers().filter(|(name, _)| fixed(name)).collect();
    if original_fixed != edited_fixed {
        return false;
    }
    let old_remove: Vec<_> = original
        .headers()
        .filter(|(name, _)| removed(name))
        .collect();
    let new_remove: Vec<_> = edited.headers().filter(|(name, _)| removed(name)).collect();
    if !new_remove.is_empty() && new_remove != old_remove {
        return false;
    }
    let old_trace: Vec<_> = original.headers().filter(|(name, _)| trace(name)).collect();
    let new_trace: Vec<_> = edited.headers().filter(|(name, _)| trace(name)).collect();
    if new_trace != old_trace
        && (new_trace.len() > 8
            || new_trace.iter().any(|(_, value)| {
                value.len() > 256 || !value.bytes().all(|b| (32..=126).contains(&b))
            }))
    {
        return false;
    }
    true
}
