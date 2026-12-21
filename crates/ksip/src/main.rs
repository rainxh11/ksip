use ksip::{
    Metrics, Outcome,
    logging::{Level, Logger, Value},
    process_datagram,
};
use ksip_sip::ParseLimits;
use std::{
    net::{SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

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
    let logger = Logger::from_env()?;
    let stopping = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stopping))?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stopping))?;
    let socket = UdpSocket::bind(address)?;
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    logger.emit(
        Level::Info,
        "SIP",
        None,
        "UDP listener started",
        &[("port", u64::from(socket.local_addr()?.port()).into())],
    );
    let mut buffer = [0_u8; 65535];
    let mut metrics = Metrics::default();
    let limits = ParseLimits::default();
    while !stopping.load(Ordering::Relaxed) {
        match socket.recv_from(&mut buffer) {
            Ok((size, peer)) => {
                let started = Instant::now();
                let decision = process_datagram(&buffer[..size], &limits);
                metrics.record(decision.outcome);
                if let Some(response) = decision.response
                    && socket.send_to(&response, peer).is_err()
                {
                    metrics.send_errors = metrics.send_errors.saturating_add(1);
                }
                if metrics.received == 1 || metrics.received % 1024 == 0 {
                    let (operation, status) = match decision.outcome {
                        Outcome::Reply200 => (Some("OPTIONS"), 200),
                        Outcome::Reply483 => (None, 483),
                        Outcome::Reply405 => (None, 405),
                        _ => (None, 0),
                    };
                    let mut fields = vec![
                        (
                            "duration_us",
                            (started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64).into(),
                        ),
                        ("bytes", (size as u64).into()),
                    ];
                    if status != 0 {
                        fields.push(("status", status.into()));
                    }
                    logger.emit(Level::Info, "SIP", operation, "Datagram processed", &fields);
                    logger.emit(
                        Level::Info,
                        "SIP",
                        None,
                        "UDP counters",
                        &[
                            ("received", metrics.received.into()),
                            ("reply_200", metrics.reply_200.into()),
                            ("reply_483", metrics.reply_483.into()),
                            ("reply_405", metrics.reply_405.into()),
                            ("invalid", metrics.invalid.into()),
                            ("ack", metrics.ack.into()),
                            ("unsupported", metrics.unsupported.into()),
                            ("send_errors", metrics.send_errors.into()),
                        ],
                    );
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(error) => logger.emit(
                Level::Error,
                "SIP",
                None,
                "UDP receive failed",
                &[("error_kind", Value::Text(format!("{:?}", error.kind())))],
            ),
        }
    }
    logger.emit(
        Level::Info,
        "SIP",
        None,
        "UDP listener stopped",
        &[
            ("received", metrics.received.into()),
            ("reply_200", metrics.reply_200.into()),
            ("reply_483", metrics.reply_483.into()),
            ("reply_405", metrics.reply_405.into()),
            ("invalid", metrics.invalid.into()),
            ("ack", metrics.ack.into()),
            ("unsupported", metrics.unsupported.into()),
            ("send_errors", metrics.send_errors.into()),
        ],
    );
    Ok(())
}
