use ksip::{Metrics, process_datagram};
use ksip_sip::ParseLimits;
use std::net::{SocketAddr, UdpSocket};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let address: SocketAddr = match args.next().as_deref() {
        None => "0.0.0.0:5060".parse()?,
        Some("--listen") => args.next().ok_or("missing --listen address")?.parse()?,
        Some(_) => return Err("usage: ksip [--listen IP:PORT]".into()),
    };
    if args.next().is_some() {
        return Err("usage: ksip [--listen IP:PORT]".into());
    }
    let socket = UdpSocket::bind(address)?;
    eprintln!(
        "{{\"event\":\"udp_listening\",\"address\":\"{}\"}}",
        socket.local_addr()?
    );
    let mut buffer = [0_u8; 65535];
    let mut metrics = Metrics::default();
    let limits = ParseLimits::default();
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((size, peer)) => {
                let decision = process_datagram(&buffer[..size], &limits);
                metrics.record(decision.outcome);
                if let Some(response) = decision.response
                    && socket.send_to(&response, peer).is_err()
                {
                    metrics.send_errors = metrics.send_errors.saturating_add(1);
                }
                if metrics.received == 1 || metrics.received % 1024 == 0 {
                    metrics.log();
                }
            }
            Err(error) => eprintln!(
                "{{\"event\":\"udp_receive_error\",\"kind\":\"{:?}\"}}",
                error.kind()
            ),
        }
    }
}
