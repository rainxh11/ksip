//! Single-input fuzz entry point; reads at most one byte beyond the default datagram cap.
use ksip_sip::{Message, ParseLimits};
use std::io::{self, Read};

fn main() -> io::Result<()> {
    let limits = ParseLimits::default();
    let mut data = Vec::new();
    io::stdin()
        .lock()
        .take((limits.max_message_bytes + 1) as u64)
        .read_to_end(&mut data)?;
    if let Ok(message) = Message::parse_datagram(&data, &limits) {
        let serialized = message.serialize();
        let round_trip_limits = ParseLimits {
            max_message_bytes: serialized.len(),
            max_header_bytes: serialized.len(),
            ..limits
        };
        assert_eq!(
            Message::parse_datagram(&serialized, &round_trip_limits),
            Ok(message)
        );
    }
    Ok(())
}
