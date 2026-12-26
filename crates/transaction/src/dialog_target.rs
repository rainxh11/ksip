//! Lookup of a native dialog's already-pinned remote target. This does not
//! authorize a peer-provided URI or mutate dialog/transaction state.
use super::{Engine, Key, Message, StartLine, flow};

impl Engine {
    /// Verify an attended-transfer consultation dialog against native ownership.
    /// The referenced consultation must have originated on this exact flow.
    pub fn owns_transfer_replacement(
        &self,
        endpoint: flow::Endpoint,
        call_id: &str,
        from_tag: &str,
        to_tag: &str,
        target_uri: &str,
        now: u64,
    ) -> bool {
        if !self.transfer_enabled || self.endpoint_for_peer(endpoint.peer()) != endpoint {
            return false;
        }
        let mut matches = self.dialogs.iter().filter(|d| {
            d.caller_endpoint == endpoint
                && d.call_id == call_id
                && d.caller_tag == from_tag
                && d.callee_tag == to_tag
                && d.initial_uri == target_uri
                && !d.terminating()
                && now < d.expires
                && (!d.media || d.media_ready)
        });
        matches.next().is_some() && matches.next().is_none()
    }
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
        if matches!(message.start_line(), StartLine::Request { method, .. } if method == "UPDATE") {
            let fields = message.transaction_fields().ok()?;
            if !endpoint.accepts_via(fields.via.transport) {
                return None;
            }
            let key = Key::from(message)?;
            return self
                .access_update_route(message, &key, endpoint.peer(), now)
                .map(|route| route.target);
        }
        let method = match message.start_line() {
            StartLine::Request { method, .. }
                if matches!(method.as_str(), "ACK" | "BYE" | "INVITE")
                    || (self.transfer_enabled && matches!(method.as_str(), "REFER" | "NOTIFY")) =>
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
        // Exact non-2xx ACKs must reach native transaction absorption even
        // though they do not authorize end-to-end dialog forwarding.
        let non2xx_ack =
            method == "ACK" && self.non2xx_ack_matches(&key, fields.to_tag, endpoint, now);
        let mut matches = self.dialogs.iter().filter_map(|dialog| {
            if dialog.call_id != key.call_id
                || now >= dialog.expires
                || (dialog.media && !dialog.media_ready)
            {
                return None;
            }
            let (target, last_request) = if dialog.caller_endpoint == endpoint
                && key.from_tag.as_deref() == Some(dialog.caller_tag.as_str())
                && fields.to_tag == Some(dialog.callee_tag.as_str())
            {
                (&dialog.callee_target, dialog.caller_request_cseq)
            } else if dialog.peer_endpoint == endpoint
                && key.from_tag.as_deref() == Some(dialog.callee_tag.as_str())
                && fields.to_tag == Some(dialog.caller_tag.as_str())
            {
                (&dialog.caller_target, dialog.callee_request_cseq)
            } else {
                return None;
            };
            if method == "ACK" {
                if non2xx_ack {
                    Some(target.clone())
                } else {
                    self.successful_dialog_ack_target(dialog, &key, endpoint.peer(), now)
                }
            } else {
                (key.cseq > last_request || duplicate).then(|| target.clone())
            }
        });
        let target = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(target)
    }
}
