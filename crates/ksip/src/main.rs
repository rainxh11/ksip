use ksip::{
    Metrics, Outcome,
    app::{self, Ingress, WorkerPool},
    logging::{Level, Logger, Value},
    process_datagram, process_message,
};
use ksip_sip::ParseLimits;
use std::{
    net::{SocketAddr, UdpSocket},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let mut listen = None;
    let mut config_path = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" if listen.is_none() => {
                listen = Some(
                    args.next()
                        .ok_or("missing --listen address")?
                        .parse::<SocketAddr>()?,
                )
            }
            "--config" if config_path.is_none() => {
                config_path = Some(PathBuf::from(args.next().ok_or("missing --config path")?))
            }
            _ => return Err("usage: ksip [--listen IP:PORT] [--config PATH]".into()),
        }
    }
    let config = config_path
        .as_deref()
        .map(ksip_config::Config::load)
        .transpose()?;
    let address = listen
        .or_else(|| config.as_ref().map(|c| c.listen))
        .unwrap_or("0.0.0.0:5060".parse()?);
    let prepared = if let Some(config) = config.as_ref() {
        let runtime = ksip_runtime::Runtime::compile(&config.component)
            .map_err(|_| "component compilation failed")?;
        let initialization = ksip_runtime::Initialization {
            generation: 1,
            config_json: config.config_json.clone(),
            config_digest: config.config_digest.clone(),
            state_schema: 1,
        };
        if !matches!(runtime.validate(&initialization), Ok(Ok(()))) {
            return Err("component initialization failed".into());
        }
        Some((runtime, initialization))
    } else {
        None
    };
    let logger = Logger::from_env()?;
    let stopping = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stopping))?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stopping))?;
    let socket = UdpSocket::bind(address)?;
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    let route_uri = config.as_ref().map(|c| format!("sip:route@{}", c.domain));
    let pool = match (prepared, config.as_ref()) {
        (Some((runtime, initialization)), Some(config)) => Some(WorkerPool::new(
            runtime,
            initialization,
            &socket,
            config.workers,
            config.queue_capacity,
            config.allow_edits,
        )?),
        _ => None,
    };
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
                let decision =
                    if let (Some(route_uri), Some(pool)) = (route_uri.as_deref(), pool.as_ref()) {
                        match app::classify(&buffer[..size], &limits, route_uri, peer) {
                            Ingress::Route(job) => {
                                pool.stats.received.fetch_add(1, Ordering::Relaxed);
                                pool.submit(job, &socket);
                                continue;
                            }
                            Ingress::Reply(response) => {
                                pool.stats.received.fetch_add(1, Ordering::Relaxed);
                                if socket.send_to(&response, peer).is_err() {
                                    pool.stats.send_errors.fetch_add(1, Ordering::Relaxed);
                                }
                                continue;
                            }
                            Ingress::Drop => {
                                pool.stats.received.fetch_add(1, Ordering::Relaxed);
                                pool.stats.dropped.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            Ingress::Native(message) => process_message(&message),
                        }
                    } else {
                        process_datagram(&buffer[..size], &limits)
                    };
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
    let app_stats = pool.as_ref().map(|pool| Arc::clone(&pool.stats));
    drop(pool);
    if let Some(stats) = app_stats {
        logger.emit(
            Level::Info,
            "SIP",
            None,
            "Component counters",
            &[
                ("received", stats.received.load(Ordering::Relaxed).into()),
                ("routed", stats.routed.load(Ordering::Relaxed).into()),
                ("dropped", stats.dropped.load(Ordering::Relaxed).into()),
                (
                    "overloaded",
                    stats.overloaded.load(Ordering::Relaxed).into(),
                ),
                ("expired", stats.expired.load(Ordering::Relaxed).into()),
                ("completed", stats.completed.load(Ordering::Relaxed).into()),
                (
                    "send_errors",
                    stats.send_errors.load(Ordering::Relaxed).into(),
                ),
            ],
        );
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
