//! Exact, state-owned association for native sends. No wire field alone is
//! sufficient to authorize a route or identify a transaction.
use super::{Engine, Key, Message, StartLine, TransactionId, flow::Endpoint};

impl Engine {
    /// Correlate only live, endpoint-pinned transaction or dialog state.
    /// Caller still has to validate and restore any host-exposed URI alias.
    pub fn correlated_at(&self, message: &Message, endpoint: Endpoint, now: u64) -> bool {
        if self.endpoint_for_peer(endpoint.peer()) != endpoint {
            return false;
        }
        let Some(key) = Key::from(message) else {
            return false;
        };
        if !endpoint.accepts_via(&key.transport) {
            return false;
        }
        match message.start_line() {
            StartLine::Response { .. } => self.transactions.iter().any(|tx| {
                now < tx.deadline
                    && tx.destination_endpoint == Some(endpoint)
                    && (tx
                        .digest
                        .as_ref()
                        .is_some_and(|digest| digest.challenge == *message)
                        || (tx.branch == key.branch
                            && tx.key.call_id == key.call_id
                            && tx.key.from_tag == key.from_tag
                            && tx
                                .forwarded
                                .as_ref()
                                .and_then(|m| m.transaction_fields().ok())
                                .is_some_and(|f| {
                                    f.cseq_number == key.cseq && f.cseq_method == key.method
                                })))
            }),
            StartLine::Request { method, uri } => {
                self.transactions.iter().any(|tx| {
                    now < tx.deadline
                        && tx.source_endpoint == endpoint
                        && (tx.key == key
                            || (matches!(method.as_str(), "ACK" | "CANCEL")
                                && tx.key.method == "INVITE"
                                && key.matches_invite(&tx.key)))
                }) || self
                    .pinned_dialog_target(message, endpoint, now)
                    .is_some_and(|target| target == *uri)
            }
        }
    }
    /// Identify the unique transaction whose currently retained message or
    /// cached response exactly equals the emitted bytes for this endpoint.
    /// Untracked or ambiguous messages have no association.
    pub fn emitted_transaction(&self, endpoint: Endpoint, bytes: &[u8]) -> Option<TransactionId> {
        if self.endpoint_for_peer(endpoint.peer()) != endpoint {
            return None;
        }
        let mut matches = self.transactions.iter().filter(|tx| {
            (tx.source_endpoint == endpoint && tx.cached.as_deref() == Some(bytes))
                || (tx.destination_endpoint == Some(endpoint)
                    && (tx
                        .forwarded
                        .as_ref()
                        .is_some_and(|m| m.serialize() == bytes)
                        || tx
                            .cancel_message
                            .as_ref()
                            .is_some_and(|m| m.serialize() == bytes)
                        || tx
                            .digest
                            .as_ref()
                            .is_some_and(|d| d.ack.serialize() == bytes)))
        });
        let transaction = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(transaction.id)
    }
}

#[cfg(test)]
mod tests {
    use super::super::same_refresh_authority;

    #[test]
    fn refresh_preserves_host_port_and_transport_for_every_supported_flow() {
        for transport in ["udp", "tcp", "tls", "ws", "wss"] {
            let original = format!("sip:a@host.invalid:5060;transport={transport}");
            let same = format!(
                "sip:b@HOST.invalid:5060;transport={}",
                transport.to_ascii_uppercase()
            );
            assert!(same_refresh_authority(&original, &same));
            assert!(!same_refresh_authority(
                &original,
                &format!("sip:b@other.invalid:5060;transport={transport}")
            ));
            assert!(!same_refresh_authority(
                &original,
                &format!("sip:b@host.invalid:5061;transport={transport}")
            ));
            let alternate = if transport == "ws" { "wss" } else { "ws" };
            assert!(!same_refresh_authority(
                &original,
                &format!("sip:b@host.invalid:5060;transport={alternate}")
            ));
        }
        assert!(same_refresh_authority(
            "sip:a@host.invalid",
            "sip:b@host.invalid;transport=udp"
        ));
        assert!(!same_refresh_authority(
            "sip:a@host.invalid;transport=ws",
            "sip:b@host.invalid;transport=ws;evil=1"
        ));
        assert!(!same_refresh_authority(
            "sip:a@host.invalid;transport=ws",
            "sip:b@host.invalid;transport=ws?x=1"
        ));
    }
}
