//! Lookup of a native dialog's already-pinned remote target. This does not
//! authorize a peer-provided URI or mutate dialog/transaction state.
use super::{Engine, Key, Message, StartLine, flow};

impl Engine {
    /// Resolve only after the request URI exactly matches a host-saved alias.
    /// `exposed_uri` must come from trusted per-dialog state, not the request.
    pub fn resolve_exposed_dialog_target(
        &self,
        message: &Message,
        endpoint: flow::Endpoint,
        exposed_uri: &str,
        now: u64,
    ) -> Option<String> {
        if exposed_uri.len() > 2048
            || !matches!(message.start_line(), StartLine::Request { uri, .. } if uri == exposed_uri)
        {
            return None;
        }
        self.pinned_dialog_target(message, endpoint, now)
    }
    /// Resolve one existing dialog for an already admitted endpoint. The caller
    /// must separately verify that the request URI equals its host-issued alias.
    /// The returned value is native state, never derived from that request URI.
    pub fn pinned_dialog_target(
        &self,
        message: &Message,
        endpoint: flow::Endpoint,
        now: u64,
    ) -> Option<String> {
        if self.endpoint_for_peer(endpoint.peer()) != endpoint {
            return None;
        }
        let method = match message.start_line() {
            StartLine::Request { method, .. }
                if matches!(method.as_str(), "ACK" | "BYE" | "INVITE") =>
            {
                method.as_str()
            }
            _ => return None,
        };
        let fields = message.transaction_fields().ok()?;
        if !endpoint.accepts_via(fields.via.transport) {
            return None;
        }
        let key = Key::from(message)?;
        let duplicate = self
            .transactions
            .iter()
            .any(|tx| tx.source_endpoint == endpoint && tx.key == key);
        let mut matches = self.dialogs.iter().filter_map(|dialog| {
            if dialog.call_id != key.call_id
                || now >= dialog.expires
                || (dialog.media && !dialog.media_ready)
            {
                return None;
            }
            let (target, last_cseq) = if dialog.caller_endpoint == endpoint
                && key.from_tag.as_deref() == Some(dialog.caller_tag.as_str())
                && fields.to_tag == Some(dialog.callee_tag.as_str())
            {
                (&dialog.callee_target, dialog.caller_cseq)
            } else if dialog.peer_endpoint == endpoint
                && key.from_tag.as_deref() == Some(dialog.callee_tag.as_str())
                && fields.to_tag == Some(dialog.caller_tag.as_str())
            {
                (&dialog.caller_target, dialog.callee_cseq)
            } else {
                return None;
            };
            let valid_sequence = if method == "ACK" {
                last_cseq > 0 && key.cseq == last_cseq
            } else {
                key.cseq > last_cseq || duplicate
            };
            valid_sequence.then_some(target)
        });
        let target = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(target.clone())
    }
}
