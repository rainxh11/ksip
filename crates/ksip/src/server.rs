use ksip_observe::ObserveUdp;
mod cluster_owner;
mod maintenance;
#[cfg(feature = "browser-edge")]
mod registered_web;
mod replica;

use ksip::{
    Metrics, Outcome,
    app::{self, Ingress, WorkerPool},
    generation::{Generation, Manager},
    logging::{Level, Logger, Value},
    process_message, proxy, registration,
};
use ksip_sip::ParseLimits;
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, VecDeque},
    net::{SocketAddr, UdpSocket},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    run_with_args(std::env::args().skip(1))
}

pub(crate) fn run_with_args(
    mut args: impl Iterator<Item = String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut listen = None;
    let mut config_path = None;
    #[cfg(feature = "dns-pin")]
    let mut dns_pin = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            #[cfg(feature = "dns-pin")]
            "--dns-pin" if dns_pin.is_none() => {
                let nameserver = args
                    .next()
                    .ok_or("missing DNS nameserver")?
                    .parse::<SocketAddr>()?;
                let target = args.next().ok_or("missing DNS target")?;
                dns_pin = Some((nameserver, target));
            }
            "--dns-pin" => {
                return Err(
                    "requires one --dns-pin IP:PORT TARGET and dns-pin build feature".into(),
                );
            }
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
    let csharp_proxy = config
        .as_ref()
        .is_some_and(|c| c.csharp_clock && c.proxy.is_some());
    let csharp_desk = config.as_ref().is_some_and(|c| c.csharp_desk);
    if csharp_desk && listen.is_some() {
        return Err("C# desk profile forbids listener overrides".into());
    }
    #[cfg(feature = "dns-pin")]
    if csharp_desk && dns_pin.is_some() {
        return Err("C# desk profile requires a fixed notifier".into());
    }
    if config.as_ref().is_some_and(|c| c.external.is_some()) {
        if listen.is_some() {
            return Err("external proxy forbids listener overrides".into());
        }
        #[cfg(feature = "dns-pin")]
        if dns_pin.is_some() {
            return Err("external proxy requires a fixed upstream".into());
        }
    }
    if csharp_proxy && listen.is_some() {
        return Err("C# proxy forbids listener overrides".into());
    }
    #[cfg(feature = "dns-pin")]
    if csharp_proxy && dns_pin.is_some() {
        return Err("C# proxy requires a fixed upstream".into());
    }
    if listen.is_some()
        && config
            .as_ref()
            .is_some_and(|c| c.reload.is_some() && c.media.is_some())
    {
        return Err("media reload forbids listener overrides".into());
    }
    if listen.is_some() && config.as_ref().is_some_and(|c| c.media_recovery.is_some()) {
        return Err("media recovery forbids listener overrides".into());
    }
    if listen.is_some() && config.as_ref().is_some_and(|c| c.cdr.is_some()) {
        return Err("CDR profile forbids listener overrides".into());
    }
    if listen.is_some() && config.as_ref().is_some_and(|c| c.maintenance.is_some()) {
        return Err("maintenance profile forbids listener overrides".into());
    }
    #[cfg(not(feature = "browser-edge"))]
    if config.as_ref().is_some_and(|c| c.websocket.is_some()) {
        return Err("native websocket listeners require browser-edge".into());
    }
    #[cfg(not(feature = "dns-pin"))]
    if config.as_ref().is_some_and(|c| c.dispatcher.is_some()) {
        return Err("dispatcher requires the dns-pin build feature".into());
    }
    #[cfg(feature = "dns-pin")]
    if dns_pin.is_some() && config.as_ref().is_some_and(|c| c.dispatcher.is_some()) {
        return Err("dispatcher cannot be combined with --dns-pin".into());
    }
    #[cfg(feature = "dns-pin")]
    if dns_pin.is_some() && config.as_ref().is_some_and(|c| c.access.is_some()) {
        return Err("access cannot be combined with --dns-pin".into());
    }
    #[cfg(feature = "dns-pin")]
    if dns_pin.is_some() && config.as_ref().is_some_and(|c| c.cdr.is_some()) {
        return Err("CDR profile cannot be combined with --dns-pin".into());
    }
    #[cfg(feature = "dns-pin")]
    if dns_pin.is_some() && config.as_ref().is_some_and(|c| c.maintenance.is_some()) {
        return Err("maintenance profile cannot be combined with --dns-pin".into());
    }
    #[cfg(feature = "dns-pin")]
    if dns_pin.is_some() && config.as_ref().is_some_and(|c| c.scoped_grants.is_some()) {
        return Err("scoped-v02 cannot be combined with --dns-pin".into());
    }
    if listen.is_some()
        && config
            .as_ref()
            .and_then(|c| c.registrar.as_ref())
            .is_some_and(|r| r.cluster.is_some())
    {
        return Err("cluster listener overrides are forbidden".into());
    }
    let address = listen
        .or_else(|| config.as_ref().map(|c| c.listen))
        .unwrap_or("0.0.0.0:5060".parse()?);
    // Hold a trusted restart-fence lease until the matching generation and
    // native transaction owner are installed. No listener is opened first.
    let restart = match config.as_ref() {
        Some(config) => config
            .reload
            .as_ref()
            .map(|r| r.startup(&config.config_digest))
            .transpose()?
            .flatten(),
        None => None,
    };
    // Compile and instantiate the explicitly selected ABI before opening any listener.
    let (prepared, typed_prepared) = if let Some(config) = config.as_ref() {
        let startup_generation = restart.as_ref().map_or(1, |fence| fence.generation);
        let component = restart
            .as_ref()
            .and_then(|fence| fence.component.as_deref())
            .unwrap_or(&config.component);
        let initialization = ksip_runtime::Initialization {
            generation: startup_generation,
            config_json: config.config_json.clone(),
            config_digest: config.config_digest.clone(),
            state_schema: 1,
        };
        if let Some(profile) = &config.external {
            let proxy = config.proxy.as_ref().ok_or("external proxy missing")?;
            let registry = ksip_runtime::external::Registry::new(
                profile.clone(),
                component,
                &config.domain,
                &[
                    address,
                    proxy.advertised,
                    proxy.trusted_ingress,
                    proxy.upstream,
                ],
            )
            .map_err(|_| "invalid external destination or trust material")?;
            signal_hook::flag::register(signal_hook::consts::SIGUSR1, registry.revoked.clone())?;
            let generation = Generation::stage_external(
                component,
                &initialization,
                startup_generation,
                registry,
            )
            .map_err(|_| "external component validation failed")?;
            (None, Some(generation))
        } else if let Some(grants) = config.scoped_grants {
            let grants = ksip_runtime::ScopedGrants {
                read_request_uri: grants.read_request_uri,
                rewrite_request_uri: grants.rewrite_request_uri,
                append_header: grants.append_header,
                relay: grants.relay,
            };
            let generation =
                Generation::stage_typed(component, &initialization, startup_generation, grants)
                    .map_err(|_| "typed component validation failed")?;
            (None, Some(generation))
        } else {
            let runtime = if config.csharp_access {
                ksip_runtime::Runtime::compile_csharp_access(component)
            } else if csharp_proxy || csharp_desk {
                ksip_runtime::Runtime::compile_csharp_proxy(component)
            } else if config.csharp_clock {
                ksip_runtime::Runtime::compile_csharp_diagnostic(&config.component)
            } else {
                ksip_runtime::Runtime::compile(&config.component)
            }
            .map_err(|_| "component compilation failed")?;
            if !matches!(runtime.validate(&initialization), Ok(Ok(()))) {
                return Err("component initialization failed".into());
            }
            (Some((Arc::new(runtime), Arc::new(initialization))), None)
        }
    } else {
        (None, None)
    };
    let logger = Logger::from_env()?;
    #[cfg(feature = "dns-pin")]
    let dispatcher = config
        .as_ref()
        .and_then(|c| c.dispatcher.as_ref())
        .map(ksip::dispatcher::Controller::start)
        .transpose()?;
    #[cfg(feature = "dns-pin")]
    let dns_expiry = dns_pin
        .map(|(address, target)| resolve_upstream(config.as_ref(), address, target, &logger))
        .transpose()?;
    let stopping = Arc::new(AtomicBool::new(false));
    let drain_requested = Arc::new(AtomicBool::new(false));
    let maintenance = config
        .as_ref()
        .and_then(|c| c.maintenance)
        .map(|c| maintenance::Maintenance::new(Duration::from_millis(c.timeout_ms)));
    let term = if maintenance.is_some() {
        &drain_requested
    } else {
        &stopping
    };
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(term))?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stopping))?;
    #[cfg(feature = "browser-edge")]
    if let (Some(config), Some(path), Some((runtime, initialization))) = (
        config.as_ref().filter(|c| c.access.is_some()),
        config_path.as_deref(),
        prepared.as_ref(),
    ) {
        if listen.is_some() {
            return Err("access listener overrides are forbidden".into());
        }
        return crate::access_server::run(
            config,
            path,
            runtime.clone(),
            initialization.clone(),
            stopping,
            &logger,
        );
    }
    let socket = UdpSocket::bind(address)?;
    if let Some(media) = config.as_ref().and_then(|c| c.media) {
        let bound = socket.local_addr()?;
        if bound.port() == media.endpoint.port()
            && (bound.ip().is_unspecified() || normalize_ip(bound.ip()) == media.endpoint.ip())
        {
            return Err("media endpoint conflicts with listener".into());
        }
    }
    if let Some(proxy) = config.as_ref().and_then(|c| c.proxy.as_ref()) {
        let bound = socket.local_addr()?;
        let conflicts = |upstream: SocketAddr| {
            bound.port() == upstream.port()
                && normalize_ip(bound.ip()) == normalize_ip(upstream.ip())
        };
        if conflicts(proxy.upstream)
            || proxy
                .group
                .as_ref()
                .is_some_and(|group| conflicts(group.alternate))
            || config
                .as_ref()
                .and_then(|c| c.dispatcher.as_ref())
                .is_some_and(|d| d.members.iter().any(|m| conflicts(m.expected)))
        {
            return Err("proxy upstream conflicts with listener".into());
        }
    }
    socket.set_read_timeout(Some(Duration::from_millis(
        if config
            .as_ref()
            .is_some_and(|c| c.proxy.is_some() || c.registrar.is_some())
        {
            20
        } else {
            250
        },
    )))?;
    let route_uri = config.as_ref().map(|c| format!("sip:route@{}", c.domain));
    let pool = match (prepared.as_ref(), config.as_ref()) {
        (Some((runtime, initialization)), Some(config)) if config.reload.is_none() => {
            Some(WorkerPool::new(
                Arc::clone(runtime),
                Arc::clone(initialization),
                &socket,
                config.workers,
                config.queue_capacity,
                config.allow_edits,
            )?)
        }
        _ => None,
    };
    let (mut engine, proxy_workers) = match (
        prepared.is_some() || typed_prepared.is_some(),
        config.as_ref(),
    ) {
        (true, Some(config)) if config.proxy.is_some() => {
            let proxy = config.proxy.as_ref().expect("checked proxy");
            let mut engine = ksip_transaction::Engine::new(ksip_transaction::Config {
                advertised: proxy.advertised,
                trusted_ingress: proxy.trusted_ingress,
                upstream: proxy.upstream,
                domain: config.domain.clone(),
                target_domain: proxy.target_domain.clone(),
                alternate: config
                    .dispatcher
                    .as_ref()
                    .map(|d| d.members[1].expected)
                    .or_else(|| proxy.group.as_ref().map(|group| group.alternate)),
                max_transactions: proxy.max_transactions,
            });
            if config
                .dispatcher
                .as_ref()
                .is_some_and(|d| d.consultation_affinity)
                && !engine.enable_consultation_affinity()
            {
                return Err("consultation affinity unavailable for this engine".into());
            }
            if proxy.group.as_ref().is_some_and(|g| g.serial_failure_retry)
                && !engine.enable_serial_failure_retry()
            {
                return Err("serial failure retry unavailable for this engine".into());
            }
            if (config.stream.is_some() || config.outbound.is_some())
                && proxy.group.is_none()
                && config.dispatcher.is_none()
            {
                let tcp_port = config
                    .stream
                    .as_ref()
                    .and_then(|stream| stream.tcp_listen)
                    .map_or(proxy.advertised.port(), |listen| listen.port());
                let tls_port = config
                    .stream
                    .as_ref()
                    .and_then(|stream| stream.tls.as_ref())
                    .map_or(proxy.advertised.port(), |tls| tls.listen.port());
                if !engine.configure_stream_routes(tcp_port, tls_port) {
                    return Err("stream route configuration failed".into());
                }
            }
            let mut workers = proxy::Workers::new(proxy::WorkerConfig {
                listener: socket.local_addr()?,
                trusted: Some(proxy.trusted_ingress),
                domain: config.domain.clone(),
                target_domain: proxy.target_domain.clone(),
                group: proxy.group.clone(),
                services: config.services.is_some(),
                allow_edits: config.allow_edits,
                workers: config.workers,
                capacity: config.queue_capacity,
            });
            if let Some(profile) = &config.external {
                workers.enable_external(profile.stores)?;
            }
            (Some(engine), Some(workers))
        }
        (true, Some(config)) if config.registrar.is_some() => {
            let registrar = config.registrar.as_ref().expect("checked registrar");
            let mut engine = ksip_transaction::Engine::new_registered(
                registrar.advertised,
                config.domain.clone(),
                1024,
            );
            if let Some(web) = config.websocket.as_ref().filter(|web| web.registrar_calls)
                && !engine.configure_registered_web(
                    web.ws_listen.map(|addr| addr.port()),
                    web.wss.as_ref().map(|tls| tls.listen.port()),
                )
            {
                return Err("invalid WebSocket registrar listener identity".into());
            }
            let workers = proxy::Workers::new(proxy::WorkerConfig {
                listener: socket.local_addr()?,
                trusted: None,
                domain: config.domain.clone(),
                target_domain: String::new(),
                group: None,
                services: false,
                allow_edits: false,
                workers: config.workers,
                capacity: config.queue_capacity,
            });
            (Some(engine), Some(workers))
        }
        _ => (None, None),
    };
    #[cfg(target_os = "linux")]
    if let Some(settings) = config
        .as_ref()
        .and_then(|c| c.registrar.as_ref())
        .and_then(|r| r.cluster.as_ref())
    {
        let engine = engine
            .as_mut()
            .ok_or("cluster transaction engine unavailable")?;
        let enabled = if settings.role == "owner" {
            engine.enable_cluster_owner(settings.peer_sip)
        } else {
            engine.enable_cluster_replica(settings.peer_sip)
        };
        if !enabled {
            return Err("cluster transaction engine configuration failed".into());
        }
    }
    let fork_media = config
        .as_ref()
        .and_then(|c| c.proxy.as_ref())
        .and_then(|proxy| proxy.group.as_ref())
        .is_some_and(|group| group.media_single_dialog)
        && config.as_ref().is_some_and(|c| c.media.is_some());
    let media = config
        .as_ref()
        .and_then(|c| c.media)
        .map(|settings| {
            let coordinator =
                if let Some(recovery) = config.as_ref().and_then(|c| c.media_recovery.as_ref()) {
                    ksip::media::Coordinator::new_durable(settings, &recovery.directory)
                } else if let Some(bridge) = config.as_ref().and_then(|c| c.media_webrtc) {
                    let proxy = config
                        .as_ref()
                        .and_then(|c| c.proxy.as_ref())
                        .ok_or("WebRTC media requires proxy")?;
                    ksip::media::Coordinator::new_webrtc(
                        settings,
                        proxy.trusted_ingress.ip(),
                        bridge.browser_ip,
                        bridge.pbx_ip,
                    )
                } else if fork_media {
                    ksip::media::Coordinator::new_fork(settings)
                } else {
                    ksip::media::Coordinator::new(settings)
                };
            coordinator
                .map(RefCell::new)
                .map_err(|_| "media initialization failed")
        })
        .transpose()?;
    if let Some(slots) = media
        .as_ref()
        .and_then(|owner| owner.borrow().recovered_slots())
    {
        logger.emit(
            Level::Info,
            "SIP",
            None,
            "Media recovery journal opened",
            &[("retained", (slots as u64).into())],
        );
    }
    if media.is_some()
        && !engine.as_mut().is_some_and(|engine| {
            if fork_media {
                engine.enable_fork_media()
            } else if config
                .as_ref()
                .and_then(|c| c.media)
                .is_some_and(|m| m.delayed_offer)
            {
                engine.enable_delayed_media()
            } else {
                engine.enable_media()
            }
        })
    {
        return Err("media requires a fresh proxy engine".into());
    }
    let generations = if engine.is_some() {
        typed_prepared
            .or_else(|| {
                prepared.as_ref().map(|(runtime, initialization)| {
                    Generation::new(Arc::clone(runtime), Arc::clone(initialization))
                })
            })
            .map(Manager::new)
    } else {
        None
    };
    if let (Some(engine), Some(manager)) = (engine.as_mut(), generations.as_ref()) {
        engine.set_active_generation(manager.active().id);
    }
    drop(restart);
    let reload = match (
        config.as_ref().and_then(|config| config.reload.as_ref()),
        generations.as_ref(),
    ) {
        (Some(reload), Some(generations)) => {
            let signal = Arc::new(AtomicBool::new(false));
            signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(&signal))?;
            logger.emit(
                Level::Info,
                "SIP",
                None,
                "Stateless application routing disabled for reload",
                &[],
            );
            logger.emit(
                Level::Info,
                "SIP",
                None,
                "Routing generation activated",
                &[("generation", generations.active().id.into())],
            );
            Some(crate::reload::Controller::new(
                reload.clone(),
                Arc::clone(&generations.active().init),
                signal,
                generations.active(),
            ))
        }
        (Some(_), _) => return Err("reload requires a configured proxy".into()),
        _ => None,
    };
    drop(prepared);

    let mut registrar = config
        .as_ref()
        .and_then(|config| {
            config.registrar.as_ref().map(|registrar| {
                let mut server = registration::Server::new(
                    config.domain.clone(),
                    registrar.credentials.clone(),
                    registrar.nonce_ttl_seconds,
                )?;
                if registrar.received_udp {
                    server.enable_received_udp()?;
                }
                Ok::<_, &'static str>(server)
            })
        })
        .transpose()?;
    let recovery_clock = Instant::now();
    let durability = match (
        registrar.as_mut(),
        config
            .as_ref()
            .and_then(|c| c.registrar.as_ref())
            .and_then(|r| r.persistence.as_ref()),
    ) {
        (Some(registrar), Some(settings)) => Some(DurableRegistrar::start(
            registrar,
            settings,
            recovery_clock,
        )?),
        _ => None,
    };
    let services = match config.as_ref().and_then(|config| config.services) {
        Some(services) => Some(crate::continuations::Coordinator::new(
            services,
            config
                .as_ref()
                .expect("services configuration")
                .domain
                .clone(),
        )?),
        None => None,
    };
    // Allocate reliable flow IDs once per server, across all listener types.
    let flow_ids = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let outbound = config
        .as_ref()
        .and_then(|config| config.outbound.as_ref().map(|outbound| (config, outbound)))
        .map(|(config, outbound)| {
            OutboundState::start(
                config,
                outbound,
                Arc::clone(&flow_ids),
                Arc::clone(&stopping),
            )
        })
        .transpose()?;
    let (stream_servers, stream_input) = match config.as_ref().and_then(|c| c.stream.as_ref()) {
        Some(stream) if engine.is_some() && config.as_ref().is_some_and(|c| c.proxy.is_some()) => {
            let (servers, input) = ksip::stream::StreamServers::start_proxy_with_ids(
                stream,
                Arc::clone(&stopping),
                Arc::clone(&flow_ids),
            )?;
            (Some(servers), Some(input))
        }
        Some(stream) => (
            Some(ksip::stream::StreamServers::start(
                stream,
                Arc::clone(&stopping),
            )?),
            None,
        ),
        None => (None, None),
    };
    #[cfg(feature = "browser-edge")]
    let web = match config.as_ref().and_then(|c| c.websocket.as_ref()) {
        None => None,
        Some(settings) => {
            match ksip::ws_access::WebSocketServers::start(
                settings,
                stopping.clone(),
                Arc::clone(&flow_ids),
            ) {
                Ok(listeners) => Some(WebListeners {
                    listeners,
                    flows: Default::default(),
                }),
                Err(error) => {
                    stopping.store(true, Ordering::Release);
                    if let Some(servers) = stream_servers {
                        servers.join();
                    }
                    return Err(error.into());
                }
            }
        }
    };
    let registrar_received = 0_u64;
    let registrar_send_errors = 0_u64;
    let clock_start = if durability.is_some() {
        recovery_clock
    } else {
        Instant::now()
    };
    #[cfg(target_os = "linux")]
    let cluster = config
        .as_ref()
        .and_then(|c| c.registrar.as_ref())
        .and_then(|r| r.cluster.as_ref())
        .map(|c| {
            ksip::cluster::session::Session::start(
                c,
                wall_seconds().map_err(|_| "cluster clock unavailable")?,
            )
            .map(RefCell::new)
            .map_err(|_| "cluster startup failed")
        })
        .transpose()?;
    let cdr = if let Some(settings) = config.as_ref().and_then(|c| c.cdr.as_ref()) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "CDR clock unavailable")?
            .as_micros();
        let origin = u64::try_from(now).map_err(|_| "CDR clock unavailable")?;
        let limits = ksip::outbox::Limits {
            records: settings.records,
            bytes: settings.bytes,
        };
        let policy = ksip::outbox::driver::Settings {
            retry_interval: Duration::from_millis(100),
            delivery_timeout: Duration::from_secs(2),
            prune_interval: Duration::from_secs(1),
            acknowledged_retention_us: settings
                .retention_seconds
                .checked_mul(1_000_000)
                .ok_or("invalid CDR retention")?,
            batch: 32,
        };
        let accounting = ksip::cdr::Accounting::open(
            &settings.producer_dir,
            &settings.consumer_dir,
            limits,
            limits,
            policy,
            origin,
        )
        .map_err(|error| format!("CDR storage initialization failed: {error}"))?;
        if !engine
            .as_mut()
            .is_some_and(|engine| engine.enable_dialog_events(2048))
        {
            return Err("CDR native dialog events unavailable".into());
        }
        Some(accounting)
    } else {
        None
    };
    let proxy_send_errors = 0_u64;
    let proxy_received = 0_u64;
    let proxy_input_burst = 0_usize;
    logger.emit(
        Level::Info,
        "SIP",
        None,
        "UDP listener started",
        &[("port", u64::from(socket.local_addr()?.port()).into())],
    );

    let subscriptions = if let Some(c) = config.as_ref()
        && let Some(reg) = c.registrar.as_ref()
        && let Some(peer) = reg.event_peer
    {
        Some(ksip::subscriptions::Relay::new(
            peer,
            reg.backup_event_peer,
            reg.advertised,
            c.domain.clone(),
            generations
                .as_ref()
                .ok_or("missing registrar policy")?
                .active(),
        )?)
    } else {
        None
    };
    let admission =
        ksip::admission::Admission::for_proxy(0, config.as_ref().and_then(|c| c.proxy.as_ref()));
    let mut state = LoopState {
        subscriptions,
        cluster_routes: replica::Routes::new(config.as_ref()),
        #[cfg(feature = "dns-pin")]
        dns_expiry,
        #[cfg(feature = "dns-pin")]
        dispatcher,
        #[cfg(feature = "dns-pin")]
        dispatch_reservations: HashMap::new(),
        cdr,
        last_cdr_health: None,
        maintenance,
        drain_requested,
        drain_timed_out: false,
        config,
        stopping,
        socket,
        route_uri,
        pool,
        engine,
        proxy_workers,
        generations,
        reload,
        services,
        media,
        media_failures: Cell::new(0),
        registrar,
        #[cfg(target_os = "linux")]
        cluster,
        durability,
        #[cfg(feature = "browser-edge")]
        web,
        stream_servers,
        stream_input,
        outbound,
        stream_flows: RefCell::new(HashMap::new()),
        logger,
        clock_start,
        registrar_received,
        registrar_send_errors,
        proxy_send_errors,
        proxy_received,
        proxy_input_burst,
        admission,
        metrics: Metrics::default(),
    };
    ingress_loop(&mut state);
    let storage_failed = state.durability.as_ref().is_some_and(|d| d.failed);
    let drain_timed_out = state.drain_timed_out;
    shutdown(state);
    if storage_failed {
        Err("registrar storage failed".into())
    } else if drain_timed_out {
        Err("maintenance drain timed out with uncertain work".into())
    } else {
        Ok(())
    }
}
struct DurablePending {
    generation: u64,
    candidate: registration::DurableCandidate,
    response: Vec<u8>,
    peer: SocketAddr,
    deadline: Instant,
}
struct DurableRegistrar {
    worker: ksip::registrar_storage::Worker,
    generation: u64,
    pending: Option<DurablePending>,
    last_wall: u64,
    failed: bool,
}
fn wall_seconds() -> Result<u64, &'static str> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| "invalid registrar clock")
}
impl DurableRegistrar {
    fn start(
        registrar: &mut registration::Server,
        settings: &ksip_config::RegistrarPersistence,
        start: Instant,
    ) -> Result<Self, &'static str> {
        let key_name = settings
            .key_ref
            .strip_prefix("env:")
            .ok_or("invalid registrar secret reference")?;
        let secret = zeroize::Zeroizing::new(
            std::env::var(key_name).map_err(|_| "missing registrar secret")?,
        );
        let key = zeroize::Zeroizing::new(secret.as_bytes().to_vec());
        let worker =
            ksip::registrar_storage::Worker::start(PathBuf::from(&settings.directory), key)
                .map_err(|_| "registrar storage unavailable")?;
        registrar.enable_durable_udp(
            settings
                .allowed
                .iter()
                .map(|entry| (entry.aor.clone(), entry.contact.clone()))
                .collect(),
        )?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let snapshot = loop {
            match worker
                .try_recv()
                .map_err(|_| "registrar storage unavailable")?
            {
                Some(ksip::registrar_storage::Completion::Ready(Ok(snapshot))) => break snapshot,
                Some(_) => return Err("invalid registrar storage"),
                None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(2)),
                None => return Err("registrar storage startup timeout"),
            }
        };
        let wall = wall_seconds()?;
        let generation = match snapshot {
            None if settings.expected_generation == 0 => 0,
            Some(snapshot)
                if snapshot.generation == settings.expected_generation
                    && snapshot.generation != 0 =>
            {
                registrar
                    .recover_durable(
                        &snapshot.bytes,
                        start.elapsed().as_secs(),
                        wall,
                        snapshot.generation,
                    )
                    .map_err(|_| "registrar snapshot recovery failed")?;
                snapshot.generation
            }
            _ => return Err("registrar generation fence mismatch"),
        };
        Ok(Self {
            worker,
            generation,
            pending: None,
            last_wall: wall,
            failed: false,
        })
    }
}
fn service_durability(state: &mut LoopState) {
    let Some(durable) = state.durability.as_mut() else {
        return;
    };
    match durable.worker.try_recv() {
        Ok(None) => {
            if durable
                .pending
                .as_ref()
                .is_some_and(|p| Instant::now() >= p.deadline)
            {
                durable.failed = true;
                state.stopping.store(true, Ordering::Release);
            }
        }
        Ok(Some(ksip::registrar_storage::Completion::Stored {
            operation,
            generation,
            result: Ok(()),
        })) => {
            let Some(pending) = durable
                .pending
                .take()
                .filter(|p| p.generation == generation && operation == generation)
            else {
                durable.failed = true;
                state.stopping.store(true, Ordering::Release);
                return;
            };
            let Some(registrar) = state.registrar.as_mut() else {
                durable.failed = true;
                state.stopping.store(true, Ordering::Release);
                return;
            };
            let response = match registrar.commit_durable(
                pending.candidate,
                &pending.response,
                state.clock_start.elapsed().as_secs(),
            ) {
                Ok(response) => response,
                Err(_) => {
                    durable.failed = true;
                    state.stopping.store(true, Ordering::Release);
                    return;
                }
            };
            durable.generation = generation;
            state.logger.emit(
                Level::Info,
                "SIP",
                None,
                "Registrar snapshot committed",
                &[("generation", generation.into())],
            );
            if state.socket.sip_send_to(&response, pending.peer).is_err() {
                state.registrar_send_errors = state.registrar_send_errors.saturating_add(1);
            }
        }
        _ => {
            durable.failed = true;
            state
                .logger
                .emit(Level::Error, "SIP", None, "Registrar storage failed", &[]);
            state.stopping.store(true, Ordering::Release);
        }
    }
}

struct LoopState {
    subscriptions: Option<ksip::subscriptions::Relay>,
    cluster_routes: Option<replica::Routes>,
    #[cfg(feature = "dns-pin")]
    dns_expiry: Option<Instant>,
    #[cfg(feature = "dns-pin")]
    dispatcher: Option<ksip::dispatcher::Controller>,
    #[cfg(feature = "dns-pin")]
    dispatch_reservations: HashMap<ksip_transaction::TransactionId, u64>,
    cdr: Option<ksip::cdr::Accounting>,
    last_cdr_health: Option<ksip::cdr::Health>,
    maintenance: Option<maintenance::Maintenance>,
    drain_requested: Arc<AtomicBool>,
    drain_timed_out: bool,
    config: Option<ksip_config::Config>,
    stopping: Arc<AtomicBool>,
    socket: UdpSocket,
    route_uri: Option<String>,
    pool: Option<WorkerPool>,
    engine: Option<ksip_transaction::Engine>,
    proxy_workers: Option<proxy::Workers>,
    generations: Option<Manager>,
    reload: Option<crate::reload::Controller>,
    services: Option<crate::continuations::Coordinator>,
    media: Option<RefCell<ksip::media::Coordinator>>,
    media_failures: Cell<u64>,
    registrar: Option<registration::Server>,
    #[cfg(target_os = "linux")]
    cluster: Option<RefCell<ksip::cluster::session::Session>>,
    durability: Option<DurableRegistrar>,
    #[cfg(feature = "browser-edge")]
    web: Option<WebListeners>,
    stream_servers: Option<ksip::stream::StreamServers>,
    stream_input: Option<ksip::stream::ProxyInput>,
    outbound: Option<OutboundState>,
    stream_flows: RefCell<HashMap<SocketAddr, StreamFlow>>,
    logger: Logger,
    clock_start: Instant,
    registrar_received: u64,
    registrar_send_errors: u64,
    proxy_send_errors: u64,
    proxy_received: u64,
    proxy_input_burst: usize,
    admission: ksip::admission::Admission,
    metrics: Metrics,
}
struct StreamFlow {
    id: u64,
    tls: bool,
    output: StreamOutput,
}
enum StreamOutput {
    #[cfg(feature = "browser-edge")]
    Web {
        output: ksip_ws_edge::native::Output,
        alive: Arc<AtomicBool>,
    },
    Inbound {
        output: std::sync::mpsc::SyncSender<Vec<u8>>,
        alive: Arc<AtomicBool>,
    },
    Outbound(ksip_transport::outbound::OutboundFlow),
}
impl StreamFlow {
    fn alive(&self) -> bool {
        match &self.output {
            #[cfg(feature = "browser-edge")]
            StreamOutput::Web { alive, .. } => alive.load(Ordering::Acquire),
            StreamOutput::Inbound { alive, .. } => alive.load(Ordering::Acquire),
            StreamOutput::Outbound(flow) => flow.is_alive(),
        }
    }
    fn send(&self, bytes: Vec<u8>) -> bool {
        match &self.output {
            #[cfg(feature = "browser-edge")]
            StreamOutput::Web { output, alive } => {
                alive.load(Ordering::Acquire) && output.try_send(bytes).is_ok()
            }
            StreamOutput::Inbound { output, alive } => {
                alive.load(Ordering::Acquire) && output.try_send(bytes).is_ok()
            }
            StreamOutput::Outbound(flow) => flow.try_send(bytes).is_ok(),
        }
    }
    fn endpoint(&self, peer: SocketAddr) -> ksip_transaction::flow::Endpoint {
        use ksip_transaction::flow::{Endpoint, FlowId, ReliableTransport};
        Endpoint::Reliable {
            peer,
            transport: match &self.output {
                #[cfg(feature = "browser-edge")]
                StreamOutput::Web { .. } if self.tls => ReliableTransport::Wss,
                #[cfg(feature = "browser-edge")]
                StreamOutput::Web { .. } => ReliableTransport::Ws,
                _ if self.tls => ReliableTransport::Tls,
                _ => ReliableTransport::Tcp,
            },
            id: FlowId::new(self.id).expect("listener allocates nonzero flow IDs"),
        }
    }
}
const OUTBOUND_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

struct OutboundState {
    peer: SocketAddr,
    tls: bool,
    pending: Option<ksip_transport::outbound::OutboundFlow>,
    events: std::sync::mpsc::Receiver<ksip_transport::outbound::Event>,
    sender: std::sync::mpsc::SyncSender<ksip_transport::outbound::Event>,
    mode: ksip_transport::outbound::Mode,
    admission: Arc<ksip_transport::connection::Admission>,
    limits: ksip_transport::connection::Limits,
    ids: Arc<std::sync::atomic::AtomicU64>,
    stopping: Arc<AtomicBool>,
    retry_at: Instant,
}
impl OutboundState {
    fn start(
        config: &ksip_config::Config,
        outbound: &ksip_config::OutboundConfig,
        ids: Arc<std::sync::atomic::AtomicU64>,
        stopping: Arc<AtomicBool>,
    ) -> std::io::Result<Self> {
        use ksip_transport::{
            connection::{Admission, Limits, client_config_pem},
            outbound::{Mode, OutboundFlow},
        };
        let peer = config
            .proxy
            .as_ref()
            .ok_or_else(|| std::io::Error::other("outbound requires proxy"))?
            .upstream;
        let (mode, tls) = match outbound {
            ksip_config::OutboundConfig::Tcp => (Mode::Tcp, false),
            ksip_config::OutboundConfig::Tls(settings) => (
                Mode::Tls {
                    server_name: settings.server_name.clone(),
                    config: client_config_pem(
                        &settings.certificate,
                        &settings.private_key,
                        &settings.server_ca,
                    )?,
                },
                true,
            ),
        };
        let (sender, events) = std::sync::mpsc::sync_channel(64);
        let limits = Limits {
            read_timeout: Duration::from_secs(5),
            ..Limits::default()
        };
        let admission = Arc::new(Admission::new(1)?);
        let flow = OutboundFlow::start_with_idle_timeout(
            peer,
            mode.clone(),
            Arc::clone(&admission),
            limits,
            Arc::clone(&ids),
            sender.clone(),
            Arc::clone(&stopping),
            OUTBOUND_IDLE_TIMEOUT,
        )?;
        Ok(Self {
            peer,
            tls,
            pending: Some(flow),
            events,
            sender,
            mode,
            admission,
            limits,
            ids,
            stopping,
            retry_at: Instant::now() + Duration::from_secs(1),
        })
    }
    fn ready(&self, flows: &RefCell<HashMap<SocketAddr, StreamFlow>>) -> bool {
        flows
            .borrow()
            .get(&self.peer)
            .is_some_and(StreamFlow::alive)
    }
    fn retry_if_due(&mut self) {
        if self.pending.is_some()
            || Instant::now() < self.retry_at
            || self.stopping.load(Ordering::Acquire)
        {
            return;
        }
        self.retry_at = Instant::now() + Duration::from_secs(1);
        self.pending = ksip_transport::outbound::OutboundFlow::start_with_idle_timeout(
            self.peer,
            self.mode.clone(),
            Arc::clone(&self.admission),
            self.limits,
            Arc::clone(&self.ids),
            self.sender.clone(),
            Arc::clone(&self.stopping),
            OUTBOUND_IDLE_TIMEOUT,
        )
        .ok();
    }
}
fn service_reload(state: &mut LoopState) {
    if let (Some(reload), Some(generations), Some(engine)) = (
        state.reload.as_mut(),
        state.generations.as_mut(),
        state.engine.as_mut(),
    ) {
        let live = || {
            let mut ids = engine.live_generations();
            // A pending or uncertain NG delete can outlive both the BYE
            // transaction and its dialog. Only plain sessions allow reload.
            if let Some(media) = &state.media {
                ids.extend(media.borrow().plain_generations());
            }
            ids
        };
        if let Some(id) = reload.poll_with(generations, live, &state.logger) {
            engine.set_active_generation(id);
        }
    }
}
fn service_cdr(state: &mut LoopState) {
    let (Some(accounting), Some(engine)) = (state.cdr.as_mut(), state.engine.as_mut()) else {
        return;
    };
    let now = elapsed_ms(state.clock_start);
    match engine.drain_dialog_events() {
        Some(batch) => {
            if batch.gap {
                accounting.mark_gap();
            }
            for event in batch.events {
                let transition = match event.kind {
                    ksip_transaction::dialog_events::Kind::Confirmed => {
                        ksip::cdr::Transition::Confirmed
                    }
                    ksip_transaction::dialog_events::Kind::Ended(_) => ksip::cdr::Transition::Ended,
                };
                let item = ksip::cdr::NativeEvent {
                    dialog: event.id.get(),
                    transaction: event.transaction.0,
                    generation: event.generation,
                    revision: event.revision,
                    at_ms: event.at_ms,
                    confirmed_at_ms: event.confirmed_at_ms,
                    transition,
                };
                if accounting.observe(item, now).is_err() {
                    accounting.mark_gap();
                }
            }
        }
        None => accounting.mark_gap(),
    }
    accounting.reap(|id| {
        engine
            .transaction_generation(ksip_transaction::TransactionId(id))
            .is_some()
    });
    accounting.service(now);
    let health = accounting.health();
    if state.last_cdr_health != Some(health) {
        let (level, message) = match health {
            ksip::cdr::Health::Ready => (Level::Info, "CDR accounting ready"),
            ksip::cdr::Health::Starting => {
                (Level::Info, "CDR accounting starting; new calls disabled")
            }
            ksip::cdr::Health::Degraded => (
                Level::Warn,
                "CDR accounting unavailable; new calls disabled",
            ),
            ksip::cdr::Health::Capacity => (
                Level::Warn,
                "CDR accounting capacity exhausted; new calls disabled",
            ),
            ksip::cdr::Health::Gap => (Level::Error, "CDR accounting gap; new calls disabled"),
        };
        state.logger.emit(
            level,
            "SIP",
            None,
            message,
            &[("failures", accounting.counters.failures.into())],
        );
        state.last_cdr_health = Some(health);
    }
}
fn service_timers(state: &mut LoopState) {
    if let (Some(engine), Some(workers), Some(generations)) = (
        state.engine.as_mut(),
        state.proxy_workers.as_ref(),
        state.generations.as_ref(),
    ) {
        let now = elapsed_ms(state.clock_start);
        let mut actions = engine.expire_cluster_waits(now);
        actions.extend(engine.tick(now));
        let relay = replica::Relay::new(&state.cluster_routes, &state.cluster);
        if let (Some(relay), Some(registrar)) = (relay, state.registrar.as_mut()) {
            actions.extend(relay.poll(engine, registrar, now));
        }
        if let Some(media) = state.media.as_ref() {
            media.borrow().cancel_stale(engine);
        }
        let dispatch = Dispatch {
            cluster_routes: relay,
            workers,
            generations,
            reload: state.reload.as_ref(),
            media: state.media.as_ref(),
            logger: &state.logger,
            media_failures: &state.media_failures,
            stream_flows: &state.stream_flows,
        };
        drive_actions(
            engine,
            dispatch,
            &state.socket,
            actions,
            now,
            &mut state.proxy_send_errors,
        );
    }
}
fn service_denial(revoked: bool) -> ksip_transaction::RouteDecision {
    if revoked {
        ksip_transaction::RouteDecision::Reply {
            status: 403,
            reason: "Forbidden".into(),
        }
    } else {
        ksip_transaction::RouteDecision::Failed
    }
}
#[cfg(feature = "dns-pin")]
fn is_guarded_relay(decision: &ksip_transaction::RouteDecision) -> bool {
    matches!(
        decision,
        ksip_transaction::RouteDecision::Relay { .. }
            | ksip_transaction::RouteDecision::EditedRelay { .. }
    )
}
#[cfg(feature = "dns-pin")]
fn dns_relay_denied(
    decision: &ksip_transaction::RouteDecision,
    expiry: Option<Instant>,
    now: Instant,
) -> bool {
    is_guarded_relay(decision) && expiry.is_some_and(|end| now >= end)
}
fn service_media(state: &mut LoopState) {
    let (Some(engine), Some(workers), Some(generations), Some(media)) = (
        state.engine.as_mut(),
        state.proxy_workers.as_ref(),
        state.generations.as_ref(),
        state.media.as_ref(),
    ) else {
        return;
    };
    media.borrow().cancel_stale(engine);
    let completions = match media.borrow_mut().poll() {
        Ok(completions) => completions,
        Err(_) => return,
    };
    if media.borrow_mut().take_recovery_failure() {
        state.logger.emit(
            Level::Error,
            "SIP",
            None,
            "Media recovery journal failed",
            &[],
        );
    }
    let now = elapsed_ms(state.clock_start);
    let dispatch = Dispatch {
        cluster_routes: None,
        workers,
        generations,
        reload: state.reload.as_ref(),
        media: Some(media),
        logger: &state.logger,
        media_failures: &state.media_failures,
        stream_flows: &state.stream_flows,
    };
    for completion in completions {
        let actions = complete_media(engine, completion, now);
        drive_actions(
            engine,
            dispatch,
            &state.socket,
            actions,
            now,
            &mut state.proxy_send_errors,
        );
    }
}
fn media_phase(action: ksip_media::Action) -> ksip_transaction::MediaPhase {
    match action {
        ksip_media::Action::Offer => ksip_transaction::MediaPhase::Offer,
        ksip_media::Action::Answer => ksip_transaction::MediaPhase::Answer,
        ksip_media::Action::Delete => ksip_transaction::MediaPhase::Delete,
    }
}
fn complete_media(
    engine: &mut ksip_transaction::Engine,
    completion: ksip_media::Completion,
    now: u64,
) -> Vec<ksip_transaction::Action> {
    let id = ksip_transaction::TransactionId(completion.id);
    let revision = completion.revision;
    let phase = media_phase(completion.action);
    let delete_failed =
        completion.action == ksip_media::Action::Delete && completion.result.is_err();
    let mut actions = engine.complete_media(
        id,
        revision,
        completion.generation,
        phase,
        completion
            .result
            .map(|body| body.unwrap_or_default())
            .map_err(|_| ()),
        now,
    );
    if delete_failed {
        actions.push(ksip_transaction::Action::MediaFailure {
            id,
            revision,
            phase,
        });
    }
    actions
}
fn service_broker(state: &mut LoopState) {
    let LoopState {
        engine,
        proxy_workers,
        generations,
        reload,
        media,
        logger,
        media_failures,
        services,
        socket,
        clock_start,
        proxy_send_errors,
        stream_flows,
        ..
    } = state;
    let (Some(engine), Some(workers), Some(generations), Some(services)) = (
        engine.as_mut(),
        proxy_workers.as_ref(),
        generations.as_ref(),
        services.as_mut(),
    ) else {
        return;
    };
    let dispatch = Dispatch {
        cluster_routes: None,
        workers,
        generations,
        reload: reload.as_ref(),
        media: media.as_ref(),
        logger,
        media_failures,
        stream_flows,
    };
    let now = elapsed_ms(*clock_start);
    let actions = engine.tick(now);
    drive_actions(engine, dispatch, socket, actions, now, proxy_send_errors);
    services.cancel_stale(engine);
    for event in services.poll(engine, now) {
        match event {
            crate::continuations::Event::Native(actions) => {
                drive_actions(engine, dispatch, socket, actions, now, proxy_send_errors)
            }
            crate::continuations::Event::Resume(resume) => {
                let crate::continuations::Resume {
                    action,
                    completion,
                    user,
                    generation,
                } = *resume;
                let ksip_transaction::Action::Route {
                    id,
                    revision,
                    message,
                    peer,
                    admission,
                } = action
                else {
                    continue;
                };
                let current = generations.get(generation.id);
                if admission.is_some()
                    || !services.matches_user(engine, id, &user)
                    || engine.transaction_generation(id) != Some(generation.id)
                    || current
                        .as_ref()
                        .is_none_or(|active| !Arc::ptr_eq(active, &generation))
                {
                    let actions = engine.complete_route(
                        id,
                        revision,
                        service_denial(services.revoked()),
                        now,
                    );
                    drive_actions(engine, dispatch, socket, actions, now, proxy_send_errors);
                    continue;
                }
                let queued_at = Instant::now();
                let job = proxy::Job {
                    web: None,
                    id,
                    revision,
                    message,
                    peer,
                    admission: None,
                    queued_at,
                    started_at: queued_at,
                    executor: Arc::clone(&generation),
                    generation,
                    fallback: None,
                    resume: Some(proxy::ServiceResume { user, completion }),
                };
                if let Err((id, revision)) = workers.submit(job) {
                    let actions = engine.complete_route(
                        id,
                        revision,
                        ksip_transaction::RouteDecision::Failed,
                        now,
                    );
                    drive_actions(engine, dispatch, socket, actions, now, proxy_send_errors);
                }
            }
        }
    }
}
fn service_worker_completions(state: &mut LoopState) {
    let relay = replica::Relay::new(&state.cluster_routes, &state.cluster);
    #[cfg(feature = "browser-edge")]
    let web = state.web.as_ref();
    let received_udp = state
        .config
        .as_ref()
        .and_then(|c| c.registrar.as_ref())
        .is_some_and(|r| r.received_udp);
    #[cfg(feature = "dns-pin")]
    let dns_expiry = state.dns_expiry;
    let LoopState {
        #[cfg(feature = "dns-pin")]
        dispatcher,
        #[cfg(feature = "dns-pin")]
        dispatch_reservations,
        engine,
        proxy_workers,
        generations,
        reload,
        media,
        media_failures,
        logger,
        services,
        socket,
        registrar,
        clock_start,
        proxy_send_errors,
        proxy_input_burst,
        stream_flows,
        ..
    } = state;
    if let (Some(engine), Some(workers), Some(generations)) = (
        engine.as_mut(),
        proxy_workers.as_ref(),
        generations.as_ref(),
    ) {
        let dispatch = Dispatch {
            cluster_routes: relay,
            workers,
            generations,
            reload: reload.as_ref(),
            media: media.as_ref(),
            logger,
            media_failures,
            stream_flows,
        };
        // Service queued datagrams, including CANCEL, before policy results.

        // Limit the burst so sustained ingress cannot starve completions.
        if let Some(runtime) = generations.active().external() {
            runtime.registry.drain_revoked();
            if *proxy_input_burst >= 32 || !proxy::wakeup::queued(socket) {
                let now = elapsed_ms(*clock_start);
                let actions = engine.tick(now);
                drive_actions(engine, dispatch, socket, actions, now, proxy_send_errors);
                let actions = workers.poll_deferred(engine, now);
                drive_actions(engine, dispatch, socket, actions, now, proxy_send_errors);
            }
        }
        let pending = workers.has_pending();
        if !pending {
            *proxy_input_burst = 0;
        }
        if pending && (*proxy_input_burst >= 32 || !proxy::wakeup::queued(socket)) {
            *proxy_input_burst = 0;
            for _ in 0..64 {
                let Some(result) = workers.try_recv() else {
                    break;
                };
                let now = elapsed_ms(*clock_start);
                let mut actions = engine.expire_cluster_waits(now);
                actions.extend(engine.tick(now));
                drive_actions(engine, dispatch, socket, actions, now, proxy_send_errors);
                if let Some(services) = services.as_mut() {
                    services.cancel_stale(engine);
                }
                if engine.transaction_generation(result.id) != Some(result.generation.id) {
                    continue;
                }
                #[cfg(feature = "browser-edge")]
                if result.web.is_some() {
                    let actions = registered_web::complete(
                        engine,
                        registrar.as_mut(),
                        web,
                        stream_flows,
                        result,
                        now,
                    );
                    drive_actions(engine, dispatch, socket, actions, now, proxy_send_errors);
                    continue;
                }
                if let Some(user) = result.resumed_user.as_deref()
                    && services
                        .as_ref()
                        .is_none_or(|services| !services.matches_user(engine, result.id, user))
                {
                    let actions = engine.complete_route(
                        result.id,
                        result.revision,
                        service_denial(services.as_ref().is_some_and(|s| s.revoked())),
                        now,
                    );
                    drive_actions(engine, dispatch, socket, actions, now, proxy_send_errors);
                    continue;
                }
                if matches!(&result.decision, proxy::WorkDecision::Suspend { .. }) {
                    let proxy::WorkDecision::Suspend {
                        user,
                        suspension,
                        trace,
                    } = result.decision
                    else {
                        unreachable!()
                    };
                    let actions = if result.admission.is_none() && result.resumed_user.is_none() {
                        if result.generation.external().is_some() {
                            workers.begin_deferred(
                                engine,
                                proxy::DeferredRequest {
                                    id: result.id,
                                    revision: result.revision,
                                    generation: result.generation,
                                    user,
                                    suspension,
                                    trace,
                                },
                                now,
                            )
                        } else if let Some(services) = services.as_mut() {
                            services.begin(
                                engine,
                                crate::continuations::Submission {
                                    id: result.id,
                                    revision: result.revision,
                                    generation: result.generation,
                                    user,
                                    suspension,
                                },
                                now,
                            )
                        } else {
                            engine.complete_route(
                                result.id,
                                result.revision,
                                ksip_transaction::RouteDecision::Failed,
                                now,
                            )
                        }
                    } else {
                        engine.complete_route(
                            result.id,
                            result.revision,
                            ksip_transaction::RouteDecision::Failed,
                            now,
                        )
                    };
                    drive_actions(engine, dispatch, socket, actions, now, proxy_send_errors);
                    continue;
                }
                if matches!(&result.decision, proxy::WorkDecision::GuestTrap) {
                    let actions = recover_or_fail(engine, dispatch, result, now, logger);
                    drive_actions(engine, dispatch, socket, actions, now, proxy_send_errors);
                    continue;
                }
                let actions = if let Some(admission) = result.admission.as_ref()
                    && received_udp
                {
                    let proof = registrar.as_mut().and_then(|registrar| {
                        registrar.received_udp_proof(
                            &admission.source_aor,
                            &admission.source_contact,
                            result.peer,
                            &admission.recipient_aor,
                            result.generation.id,
                            clock_start.elapsed().as_secs(),
                        )
                    });
                    match (proof, result.decision) {
                        (Some(proof), proxy::WorkDecision::Location(uri)) => engine
                            .complete_registered_received(
                                result.id,
                                result.revision,
                                &uri,
                                &proof,
                                now,
                            ),
                        (Some(_), proxy::WorkDecision::Native(decision)) => {
                            engine.complete_route(result.id, result.revision, decision, now)
                        }
                        (Some(_), _) => engine.complete_route(
                            result.id,
                            result.revision,
                            ksip_transaction::RouteDecision::Failed,
                            now,
                        ),
                        (None, _) => {
                            engine.abandon_pending(result.id, result.revision);
                            Vec::new()
                        }
                    }
                } else if let Some(admission) = result.admission.as_ref()
                    && let Some(relay) = dispatch.cluster_routes
                    && relay.routes.owns(&admission.recipient_aor)
                    && let Some(registrar) = registrar.as_mut()
                {
                    relay.complete(engine, registrar, &result, admission, now)
                } else if let Some(admission) = result.admission.as_ref() {
                    let current = registrar.as_mut().and_then(|registrar| {
                        registrar.resolve_call(
                            &admission.source_aor,
                            &admission.source_contact,
                            result.peer,
                            &admission.recipient_aor,
                            clock_start.elapsed().as_secs(),
                        )
                    });
                    match (current, result.decision) {
                        (Some(destination), proxy::WorkDecision::Location(uri)) => engine
                            .complete_registered(
                                result.id,
                                result.revision,
                                &uri,
                                admission,
                                &destination.uri,
                                destination.peer,
                                now,
                            ),
                        (Some(_), proxy::WorkDecision::Native(decision)) => {
                            engine.complete_route(result.id, result.revision, decision, now)
                        }
                        (
                            Some(_),
                            proxy::WorkDecision::GuestTrap | proxy::WorkDecision::Suspend { .. },
                        ) => engine.complete_route(
                            result.id,
                            result.revision,
                            ksip_transaction::RouteDecision::Failed,
                            now,
                        ),
                        (None, _) => {
                            engine.abandon_pending(result.id, result.revision);
                            Vec::new()
                        }
                    }
                } else {
                    match result.decision {
                        #[cfg(feature = "dns-pin")]
                        proxy::WorkDecision::Native(ref decision)
                            if dns_relay_denied(decision, dns_expiry, Instant::now()) =>
                        {
                            engine.complete_route(
                                result.id,
                                result.revision,
                                ksip_transaction::RouteDecision::Reply {
                                    status: 503,
                                    reason: "Service Unavailable".into(),
                                },
                                now,
                            )
                        }
                        proxy::WorkDecision::Native(decision) => {
                            #[cfg(feature = "dns-pin")]
                            if let Some(dispatcher) = dispatcher.as_ref()
                                && is_guarded_relay(&decision)
                            {
                                let required =
                                    match engine.dispatch_target(result.id, result.revision, now) {
                                        Ok(peer) => peer,
                                        Err(actions) => {
                                            drive_actions(
                                                engine,
                                                dispatch,
                                                socket,
                                                actions,
                                                now,
                                                proxy_send_errors,
                                            );
                                            continue;
                                        }
                                    };
                                let Some(reservation) = dispatcher.reserve_for(required) else {
                                    let actions = engine.complete_route(
                                        result.id,
                                        result.revision,
                                        ksip_transaction::RouteDecision::Reply {
                                            status: 503,
                                            reason: "Service Unavailable".into(),
                                        },
                                        now,
                                    );
                                    drive_actions(
                                        engine,
                                        dispatch,
                                        socket,
                                        actions,
                                        now,
                                        proxy_send_errors,
                                    );
                                    continue;
                                };
                                if !engine.select_dispatch_destination(
                                    result.id,
                                    result.revision,
                                    reservation.destination,
                                    now,
                                ) {
                                    dispatcher.release(reservation.token);
                                    continue;
                                }
                                let mut actions = engine.complete_route(
                                    result.id,
                                    result.revision,
                                    decision,
                                    now,
                                );
                                if engine.dispatch_branch_active(result.id) {
                                    // The restricted dispatcher profile emits exactly one initial UDP send.
                                    // If the kernel rejects that first send, fail and release before
                                    // any subsequent action; never replay a successful or ambiguous send.
                                    let initial = match actions.as_slice() {
                                        [ksip_transaction::Action::Send { peer, bytes }]
                                            if *peer == reservation.destination =>
                                        {
                                            Some(bytes)
                                        }
                                        _ => None,
                                    };
                                    if initial.is_some_and(|bytes| {
                                        socket.sip_send_to(bytes, reservation.destination).is_ok()
                                    }) {
                                        dispatch_reservations.insert(result.id, reservation.token);
                                        actions.clear();
                                    } else {
                                        *proxy_send_errors = proxy_send_errors.saturating_add(1);
                                        actions = engine.dispatch_first_send_failed(result.id, now);
                                        dispatcher.release(reservation.token);
                                    }
                                } else {
                                    dispatcher.release(reservation.token);
                                }
                                drive_actions(
                                    engine,
                                    dispatch,
                                    socket,
                                    actions,
                                    now,
                                    proxy_send_errors,
                                );
                                continue;
                            }
                            engine.complete_route(result.id, result.revision, decision, now)
                        }
                        proxy::WorkDecision::GuestTrap
                        | proxy::WorkDecision::Suspend { .. }
                        | proxy::WorkDecision::Location(_) => engine.complete_route(
                            result.id,
                            result.revision,
                            ksip_transaction::RouteDecision::Failed,
                            now,
                        ),
                    }
                };
                drive_actions(engine, dispatch, socket, actions, now, proxy_send_errors);
            }
        }
    }
}

/// Resolve before binding. Start the TTL at the beginning of the lookup so
/// latency cannot extend the lifetime of any DNS grant.
#[cfg(feature = "dns-pin")]
fn resolve_upstream(
    config: Option<&ksip_config::Config>,
    nameserver: SocketAddr,
    target: String,
    logger: &Logger,
) -> Result<Instant, &'static str> {
    use ksip_transport::dns::{StartupPinSpec, resolve_startup_pin};
    let config = config.ok_or("DNS requires a configured proxy")?;
    let proxy = config
        .proxy
        .as_ref()
        .ok_or("DNS requires a configured proxy")?;
    if proxy.group.is_some()
        || config.media.is_some()
        || config.services.is_some()
        || config.reload.is_some()
        || config.registrar.is_some()
    {
        return Err("DNS pinning requires a fixed standalone upstream");
    }
    let spec = StartupPinSpec {
        nameserver,
        owner: proxy.target_domain.clone(),
        target,
        expected: proxy.upstream,
    };
    let started = Instant::now();
    let pin = resolve_startup_pin(&spec, 0, started + Duration::from_secs(2))
        .map_err(|_| "DNS upstream verification failed")?;
    if pin.current(started.elapsed().as_secs()) != Ok(proxy.upstream) {
        return Err("DNS upstream verification failed");
    }
    logger.emit(
        Level::Info,
        "SIP",
        None,
        "DNS upstream verified",
        &[("ttl_seconds", pin.expires_at.into())],
    );
    Ok(started + Duration::from_secs(pin.expires_at))
}

#[cfg(feature = "browser-edge")]
struct WebListeners {
    listeners: ksip::ws_access::WebSocketServers,
    flows: ksip::ws_access::Registry,
}

/// Consume only a bounded batch before returning control to native timers.
/// Closed events are best effort, so always reap failed flows as well.
#[cfg(feature = "browser-edge")]
fn service_web(state: &mut LoopState) {
    use ksip::ws_access::{AccessIncoming, Incoming};
    let Some(web) = state.web.as_mut() else {
        return;
    };
    let calls = state
        .config
        .as_ref()
        .and_then(|c| c.websocket.as_ref())
        .is_some_and(|w| w.registrar_calls);
    let now = state.clock_start.elapsed().as_secs();
    for id in web.flows.reap() {
        if let Some(registrar) = state.registrar.as_mut() {
            let _ = registrar.disconnect_flow(id, now);
        }
    }
    if calls {
        registered_web::reap(state);
    }
    for _ in 0..32 {
        let (Some(web), Some(registrar)) = (&mut state.web, &mut state.registrar) else {
            return;
        };
        let Some(event) = web.listeners.try_recv() else {
            break;
        };
        let incoming = if calls {
            web.flows.ingest_access(event)
        } else {
            web.flows.ingest(event).map(AccessIncoming::Registration)
        };
        let incoming = match incoming {
            Some(AccessIncoming::Registration(incoming)) => incoming,
            Some(AccessIncoming::Call {
                id,
                peer,
                secure,
                alive,
                message,
            }) => {
                registered_web::receive(
                    state,
                    registration::Flow {
                        id,
                        peer,
                        secure,
                        alive,
                    },
                    message,
                );
                continue;
            }
            None => continue,
        };
        let (id, response) = match incoming {
            Incoming::Disconnected { id } => {
                let _ = registrar.disconnect_flow(id, now);
                continue;
            }
            Incoming::LocalOptions { id, message } => (id, process_message(&message).response),
            Incoming::Register {
                id,
                peer,
                secure,
                alive,
                message,
            } => {
                state.registrar_received = state.registrar_received.saturating_add(1);
                let flow = registration::Flow {
                    id,
                    peer,
                    secure,
                    alive,
                };
                let reply = registrar.handle_flow(&message, &message.serialize(), &flow, now);
                (id, reply.map(|r| r.response))
            }
        };
        if let Some(bytes) = response
            && web.flows.send(id, bytes).is_err()
        {
            state.registrar_send_errors = state.registrar_send_errors.saturating_add(1);
        }
    }
}

fn service_outbound(state: &mut LoopState) {
    use ksip_transport::outbound::Event;
    let (Some(outbound), Some(engine), Some(workers), Some(generations)) = (
        state.outbound.as_mut(),
        state.engine.as_mut(),
        state.proxy_workers.as_ref(),
        state.generations.as_ref(),
    ) else {
        return;
    };
    for _ in 0..32 {
        let Ok(event) = outbound.events.try_recv() else {
            break;
        };
        match event {
            Event::Opened { id, peer } => {
                let Some(flow) = outbound.pending.take() else {
                    continue;
                };
                if id != flow.id() || peer != outbound.peer {
                    continue;
                }
                let flow = StreamFlow {
                    id,
                    tls: outbound.tls,
                    output: StreamOutput::Outbound(flow),
                };
                if engine.bind_reliable_endpoint(flow.endpoint(peer)) {
                    state.stream_flows.borrow_mut().insert(peer, flow);
                }
            }
            Event::Message { id, peer, message } => {
                let endpoint = state.stream_flows.borrow().get(&peer).and_then(|flow| {
                    (peer == outbound.peer && flow.id == id).then(|| flow.endpoint(peer))
                });
                let Some(endpoint) = endpoint else {
                    continue;
                };
                let now = elapsed_ms(state.clock_start);
                let outcome = engine.receive_endpoint(message, endpoint, now);
                let dispatch = Dispatch {
                    cluster_routes: None,
                    workers,
                    generations,
                    reload: state.reload.as_ref(),
                    media: state.media.as_ref(),
                    logger: &state.logger,
                    media_failures: &state.media_failures,
                    stream_flows: &state.stream_flows,
                };
                drive_actions(
                    engine,
                    dispatch,
                    &state.socket,
                    outcome.actions,
                    now,
                    &mut state.proxy_send_errors,
                );
            }
            Event::Closed { .. } => {}
        }
    }
    if outbound
        .pending
        .as_ref()
        .is_some_and(|flow| !flow.is_alive())
    {
        if let Some(flow) = outbound.pending.take() {
            flow.join();
        }
        outbound.retry_at = Instant::now() + Duration::from_secs(1);
    }
    let removable = state
        .stream_flows
        .borrow()
        .get(&outbound.peer)
        .is_some_and(|flow| {
            !flow.alive() && !engine.references_endpoint(flow.endpoint(outbound.peer))
        });
    if removable {
        let flow = state
            .stream_flows
            .borrow_mut()
            .remove(&outbound.peer)
            .expect("checked flow");
        if engine.release_reliable_endpoint(flow.endpoint(outbound.peer))
            && let StreamOutput::Outbound(flow) = flow.output
        {
            flow.join();
        }
        outbound.retry_at = Instant::now() + Duration::from_secs(1);
    }
    if !state.stream_flows.borrow().contains_key(&outbound.peer) {
        outbound.retry_if_due();
    }
}

fn service_streams(state: &mut LoopState) {
    let (Some(input), Some(engine), Some(workers), Some(generations)) = (
        state.stream_input.as_ref(),
        state.engine.as_mut(),
        state.proxy_workers.as_ref(),
        state.generations.as_ref(),
    ) else {
        return;
    };
    state.stream_flows.borrow_mut().retain(|peer, flow| {
        matches!(flow.output, StreamOutput::Outbound(_))
            || flow.alive()
            || !engine.release_reliable_endpoint(flow.endpoint(*peer))
    });
    for _ in 0..32 {
        let Some(event) = input.try_recv() else {
            break;
        };
        match event {
            ksip::stream::ProxyEvent::Open {
                id,
                peer,
                tls,
                output,
                alive,
            } => {
                let allowed = state
                    .config
                    .as_ref()
                    .and_then(|c| c.proxy.as_ref())
                    .is_some_and(|p| {
                        p.trusted_ingress == peer && p.upstream != peer && p.group.is_none()
                    })
                    && state.media.is_none()
                    && state.services.is_none()
                    && state.registrar.is_none();
                let mut flows = state.stream_flows.borrow_mut();
                let flow = StreamFlow {
                    id,
                    tls,
                    output: StreamOutput::Inbound { output, alive },
                };
                if allowed
                    && flows.len() < 128
                    && !flows.contains_key(&peer)
                    && !engine.references_peer(peer)
                    && engine.bind_reliable_endpoint(flow.endpoint(peer))
                {
                    flows.insert(peer, flow);
                }
            }
            ksip::stream::ProxyEvent::Message {
                id,
                peer,
                tls,
                message,
            } => {
                let allowed = state
                    .stream_flows
                    .borrow()
                    .get(&peer)
                    .is_some_and(|flow| flow.id == id && flow.tls == tls && flow.alive());
                if !allowed {
                    continue;
                }
                let endpoint = state
                    .stream_flows
                    .borrow()
                    .get(&peer)
                    .expect("flow checked")
                    .endpoint(peer);
                if state
                    .outbound
                    .as_ref()
                    .is_some_and(|outbound| !outbound.ready(&state.stream_flows))
                    && !engine.is_correlated_endpoint(&message, endpoint)
                {
                    if matches!(message.start_line(), ksip_sip::StartLine::Request { method, .. } if method != "ACK")
                        && let Ok(response) = message.local_response(503, "Service Unavailable")
                        && let Some(flow) = state.stream_flows.borrow().get(&peer)
                    {
                        let _ = flow.send(response);
                    }
                    continue;
                }
                let now = elapsed_ms(state.clock_start);
                let outcome = engine.receive_endpoint(message, endpoint, now);
                let dispatch = Dispatch {
                    cluster_routes: None,
                    workers,
                    generations,
                    reload: state.reload.as_ref(),
                    media: state.media.as_ref(),
                    logger: &state.logger,
                    media_failures: &state.media_failures,
                    stream_flows: &state.stream_flows,
                };
                drive_actions(
                    engine,
                    dispatch,
                    &state.socket,
                    outcome.actions,
                    now,
                    &mut state.proxy_send_errors,
                );
            }
        }
    }
}

fn service_maintenance(state: &mut LoopState) -> bool {
    let Some(maintenance) = state.maintenance.as_mut() else {
        return false;
    };
    let now = Instant::now();
    if state.drain_requested.load(Ordering::Acquire) && !maintenance.draining() {
        maintenance.begin(now);
        state.logger.emit(
            Level::Info,
            "SIP",
            None,
            "Maintenance draining; readiness unavailable",
            &[],
        );
    }
    if !maintenance.draining() {
        return false;
    }
    let native_idle = state
        .engine
        .as_ref()
        .is_some_and(|engine| engine.quiescence_snapshot().is_quiescent());
    let proxy_idle = state
        .proxy_workers
        .as_ref()
        .is_some_and(|workers| !workers.has_pending());
    let app_idle = state.pool.as_ref().is_none_or(|pool| !pool.has_pending());
    match maintenance.poll(now, native_idle && proxy_idle && app_idle) {
        maintenance::Decision::Serving | maintenance::Decision::Draining => false,
        maintenance::Decision::Complete => {
            state
                .logger
                .emit(Level::Info, "SIP", None, "Maintenance drain completed", &[]);
            true
        }
        maintenance::Decision::TimedOut => {
            state.drain_timed_out = true;
            state.logger.emit(
                Level::Warn,
                "SIP",
                None,
                "Maintenance drain timed out; remaining work uncertain",
                &[],
            );
            true
        }
    }
}

fn ingress_loop(state: &mut LoopState) {
    let mut buffer = [0_u8; 65535];
    let limits = ParseLimits::default();
    let mut revocation_logged = false;
    #[cfg(target_os = "linux")]
    let mut cluster_failure_logged = false;
    while !state.stopping.load(Ordering::Relaxed) {
        #[cfg(feature = "dns-pin")]
        if let (Some(dispatcher), Some(engine)) = (&state.dispatcher, &state.engine) {
            state.dispatch_reservations.retain(|id, token| {
                if engine.dispatch_branch_active(*id) {
                    true
                } else {
                    dispatcher.release(*token);
                    false
                }
            });
        }
        if !revocation_logged && state.services.as_ref().is_some_and(|s| s.revoked()) {
            revocation_logged = true;
            state
                .logger
                .emit(Level::Warn, "SIP", None, "Named services revoked", &[]);
        }
        service_timers(state);
        service_media(state);
        service_broker(state);
        service_worker_completions(state);
        service_cdr(state);
        service_durability(state);
        #[cfg(target_os = "linux")]
        if !cluster_failure_logged
            && let (Some(cluster), Some(registrar)) = (&state.cluster, &mut state.registrar)
            && cluster
                .borrow_mut()
                .tick(registrar, state.clock_start.elapsed().as_secs())
                .is_err()
        {
            state.logger.emit(
                Level::Error,
                "SIP",
                None,
                "Cluster session failed, remote authority revoked",
                &[],
            );
            cluster_failure_logged = true;
        }
        #[cfg(target_os = "linux")]
        cluster_owner::deliver(state);
        if state.stopping.load(Ordering::Acquire) || service_maintenance(state) {
            break;
        }
        service_outbound(state);
        service_streams(state);
        #[cfg(feature = "browser-edge")]
        service_web(state);
        if let (Some(relay), Some(registrar)) = (&mut state.subscriptions, &mut state.registrar) {
            for (dest, packet) in relay.tick(registrar, elapsed_ms(state.clock_start)) {
                if state.socket.sip_send_to(&packet, dest).is_err() {
                    state.proxy_send_errors = state.proxy_send_errors.saturating_add(1);
                }
            }
        }
        let received = if state
            .proxy_workers
            .as_ref()
            .is_some_and(|w| !w.wait_input(&state.socket))
        {
            Err(std::io::ErrorKind::WouldBlock.into())
        } else {
            state.socket.sip_recv_from(&mut buffer)
        };
        service_reload(state);
        if service_maintenance(state) {
            break;
        }
        let LoopState {
            cluster_routes,
            cluster,
            config,
            stopping,
            socket,
            route_uri,
            pool,
            engine,
            proxy_workers,
            generations,
            reload,
            media,
            media_failures,
            services,
            registrar,
            subscriptions,
            durability,
            cdr,
            maintenance,
            drain_requested,
            logger,
            clock_start,
            registrar_received,
            registrar_send_errors,
            proxy_send_errors,
            proxy_received,
            proxy_input_burst,
            admission,
            stream_flows,
            outbound,
            metrics,
            ..
        } = &mut *state;
        let relay = replica::Relay::new(cluster_routes, cluster);
        match received {
            Ok((size, peer)) => {
                if stream_flows.borrow().contains_key(&peer) {
                    continue;
                }
                if engine.is_some() {
                    *proxy_input_burst = proxy_input_burst.saturating_add(1);
                }
                let received_at = Instant::now();
                if !admission.preparse(peer.ip(), elapsed_ms(*clock_start)) {
                    let count = admission.counters.preparse_limited;
                    if count == 1 || count.is_multiple_of(1024) {
                        logger.emit(
                            Level::Warn,
                            "SIP",
                            None,
                            "UDP preparse limited",
                            &[("count", count.into())],
                        );
                    }
                    continue;
                }
                let parsed = ksip_sip::Message::parse_datagram(&buffer[..size], &limits);
                let correlated = parsed.as_ref().ok().is_some_and(|message| {
                    engine
                        .as_ref()
                        .is_some_and(|engine| engine.is_correlated(message, peer))
                        || subscriptions
                            .as_ref()
                            .is_some_and(|relay| relay.correlated(message, peer))
                });
                // The peer tuple is reserved. New cross-node work enters
                // through authenticated IPC, never through REGISTER or an
                // uncorrelated datagram from the configured peer address.
                if config
                    .as_ref()
                    .and_then(|c| c.registrar.as_ref())
                    .and_then(|r| r.cluster.as_ref())
                    .is_some_and(|c| c.peer_sip == peer && (c.role == "owner" || !correlated))
                {
                    continue;
                }
                if !admission.allow(peer.ip(), elapsed_ms(*clock_start), correlated) {
                    let c = &admission.counters;
                    let dropped = c
                        .source_limited
                        .saturating_add(c.global_limited)
                        .saturating_add(c.table_full)
                        .saturating_add(c.correlated_limited);
                    if dropped == 1 || dropped.is_multiple_of(1024) {
                        logger.emit(
                            Level::Warn,
                            "SIP",
                            None,
                            "UDP admission limited",
                            &[
                                ("source_limited", c.source_limited.into()),
                                ("global_limited", c.global_limited.into()),
                                ("table_full", c.table_full.into()),
                                ("correlated_limited", c.correlated_limited.into()),
                            ],
                        );
                    }
                    continue;
                }
                if maintenance
                    .as_ref()
                    .is_some_and(|m| m.draining() || drain_requested.load(Ordering::Acquire))
                    && !correlated
                {
                    if let Ok(message) = parsed.as_ref()
                        && config
                            .as_ref()
                            .and_then(|c| c.proxy.as_ref())
                            .is_some_and(|p| peer == p.trusted_ingress)
                        && matches!(message.start_line(), ksip_sip::StartLine::Request { method, .. } if method != "ACK")
                        && let Ok(response) = message.local_response(503, "Service Unavailable")
                        && socket.sip_send_to(&response, peer).is_err()
                    {
                        *proxy_send_errors = proxy_send_errors.saturating_add(1);
                    }
                    continue;
                }
                if let (Some(relay), Some(registrar), Ok(message)) =
                    (subscriptions.as_mut(), registrar.as_mut(), parsed.as_ref())
                    && ksip::subscriptions::Relay::handles(message)
                {
                    if let Some((dest, packet)) =
                        relay.receive(message, peer, registrar, elapsed_ms(*clock_start))
                        && socket.sip_send_to(&packet, dest).is_err()
                    {
                        *proxy_send_errors = proxy_send_errors.saturating_add(1);
                    }
                    continue;
                }
                if let (Some(registrar), Ok(message)) = (registrar.as_mut(), parsed.as_ref())
                    && matches!(message.start_line(), ksip_sip::StartLine::Request { method, .. } if method == "REGISTER")
                {
                    *registrar_received = registrar_received.saturating_add(1);
                    let now = clock_start.elapsed().as_secs();
                    if let Some(durable) = durability.as_mut() {
                        if durable.pending.is_some() {
                            continue;
                        }
                        if let Some((response, candidate)) =
                            registrar.prepare_durable(message, &buffer[..size], peer, now)
                        {
                            if let Some(candidate) = candidate {
                                let staged =
                                    durable.generation.checked_add(1).and_then(|generation| {
                                        let wall = wall_seconds().ok()?;
                                        if wall < durable.last_wall {
                                            return None;
                                        }
                                        let bytes = registrar
                                            .encode_durable(&candidate, now, wall, generation)
                                            .ok()?;
                                        durable.last_wall = wall;
                                        let deadline = Instant::now() + Duration::from_secs(5);
                                        durable
                                            .worker
                                            .submit(generation, generation, bytes, deadline)
                                            .ok()?;
                                        Some(DurablePending {
                                            generation,
                                            candidate,
                                            response,
                                            peer,
                                            deadline,
                                        })
                                    });
                                if let Some(pending) = staged {
                                    durable.pending = Some(pending);
                                } else {
                                    durable.failed = true;
                                    logger.emit(
                                        Level::Error,
                                        "SIP",
                                        None,
                                        "Registrar storage failed",
                                        &[],
                                    );
                                    stopping.store(true, Ordering::Release);
                                }
                            } else if socket.sip_send_to(&response, peer).is_err() {
                                *registrar_send_errors = registrar_send_errors.saturating_add(1);
                            }
                        }
                    } else {
                        if let Some(relay) = subscriptions.as_mut() {
                            // Retire expired bindings before an identical registration can reappear.
                            relay.registered(registrar, now);
                        }
                        if let Some(response) =
                            registrar.handle(message, &buffer[..size], peer, now)
                        {
                            if response.starts_with(b"SIP/2.0 200 ")
                                && let Some(relay) = subscriptions.as_mut()
                            {
                                relay.registered(registrar, now);
                            }
                            if socket.sip_send_to(&response, peer).is_err() {
                                *registrar_send_errors = registrar_send_errors.saturating_add(1);
                            }
                        }
                    }
                    continue;
                }
                if let (Some(engine), Some(workers), Some(generations), Ok(message)) = (
                    engine.as_mut(),
                    proxy_workers.as_ref(),
                    generations.as_ref(),
                    parsed.as_ref(),
                ) {
                    if outbound
                        .as_ref()
                        .is_some_and(|outbound| !outbound.ready(stream_flows))
                        && !engine.is_correlated(message, peer)
                        && !matches!(message.start_line(), ksip_sip::StartLine::Request { uri, .. } if uri == "sip:health@localhost")
                    {
                        if config
                            .as_ref()
                            .and_then(|c| c.proxy.as_ref())
                            .is_some_and(|p| peer == p.trusted_ingress)
                            && matches!(message.start_line(), ksip_sip::StartLine::Request { method, .. } if method != "ACK")
                            && let Ok(response) = message.local_response(503, "Service Unavailable")
                            && socket.sip_send_to(&response, peer).is_err()
                        {
                            *proxy_send_errors = proxy_send_errors.saturating_add(1);
                        }
                        continue;
                    }
                    let dispatch = Dispatch {
                        cluster_routes: relay,
                        workers,
                        generations,
                        reload: reload.as_ref(),
                        media: media.as_ref(),
                        logger,
                        media_failures,
                        stream_flows,
                    };
                    let now = elapsed_ms(*clock_start);
                    if relay.is_some() {
                        let expired = engine.expire_cluster_waits(now);
                        drive_actions(engine, dispatch, socket, expired, now, proxy_send_errors);
                    }
                    let outcome = engine.receive(message.clone(), peer, now);
                    let mut actions = outcome.actions;
                    if let Some(accounting) = cdr.as_mut()
                        && let Some((id, revision)) = actions.iter().find_map(|action| match action
                        {
                            ksip_transaction::Action::Route { id, revision, .. } => {
                                Some((*id, *revision))
                            }
                            _ => None,
                        })
                        && accounting.reserve_transaction(id.0).is_err()
                    {
                        actions.retain(|action| !matches!(action, ksip_transaction::Action::Route { id: candidate, .. } if *candidate == id));
                        actions.extend(engine.complete_route(
                            id,
                            revision,
                            ksip_transaction::RouteDecision::Reply {
                                status: 503,
                                reason: "Service Unavailable".into(),
                            },
                            now,
                        ));
                    }
                    if let Some(media) = media.as_ref() {
                        media.borrow().cancel_stale(engine);
                    }
                    if matches!(message.start_line(), ksip_sip::StartLine::Request { method, .. } if method == "CANCEL")
                        && let Some(services) = services.as_mut()
                    {
                        services.cancel_stale(engine);
                    }
                    drive_actions(engine, dispatch, socket, actions, now, proxy_send_errors);
                    if outcome.handled {
                        *proxy_received = proxy_received.saturating_add(1);
                        if *proxy_received == 1 || proxy_received.is_multiple_of(1024) {
                            let (operation, status) = match message.start_line() {
                                ksip_sip::StartLine::Request { method, .. } => (
                                    match method.as_str() {
                                        "INVITE" => Some("INVITE"),
                                        "ACK" => Some("ACK"),
                                        "CANCEL" => Some("CANCEL"),
                                        "BYE" => Some("BYE"),
                                        _ => Some("OTHER"),
                                    },
                                    None,
                                ),
                                ksip_sip::StartLine::Response { status, .. } => {
                                    (None, Some(u64::from(*status)))
                                }
                            };
                            let mut fields = vec![
                                ("bytes", (size as u64).into()),
                                (
                                    "duration_us",
                                    (received_at.elapsed().as_micros().min(u128::from(u64::MAX))
                                        as u64)
                                        .into(),
                                ),
                                ("received", (*proxy_received).into()),
                            ];
                            if let Some(status) = status {
                                fields.push(("status", status.into()));
                            }
                            logger.emit(
                                Level::Info,
                                "SIP",
                                operation,
                                "Proxy datagram processed",
                                &fields,
                            );
                        }
                    }
                    if outcome.handled
                        || config
                            .as_ref()
                            .and_then(|c| c.dispatcher.as_ref())
                            .is_some_and(|d| d.members.iter().any(|m| m.expected == peer))
                        || config
                            .as_ref()
                            .and_then(|c| c.proxy.as_ref())
                            .is_some_and(|p| {
                                peer == p.upstream
                                    || p.group
                                        .as_ref()
                                        .is_some_and(|group| peer == group.alternate)
                            })
                    {
                        continue;
                    }
                    // Media renegotiation is not supported by this profile.
                    // Never route an unmatched UPDATE through another path.
                    if media.is_some()
                        && matches!(message.start_line(), ksip_sip::StartLine::Request { method, .. } if method == "UPDATE")
                    {
                        continue;
                    }
                    if let (Some(registrar), Some(config)) = (registrar.as_mut(), config.as_ref())
                        && matches!(message.start_line(), ksip_sip::StartLine::Request { method, .. } if method == "INVITE")
                    {
                        let received_udp =
                            config.registrar.as_ref().is_some_and(|r| r.received_udp);
                        let fields = match if received_udp {
                            message.location_invite_received(&config.domain, peer)
                        } else {
                            message.location_invite(&config.domain, peer)
                        } {
                            Ok(fields) => fields,
                            Err(ksip_sip::RegisterError::Malformed) => continue,
                            Err(ksip_sip::RegisterError::Unauthorized) => {
                                if let Ok(response) = message.local_response(403, "Forbidden")
                                    && (!received_udp || response.len() <= size)
                                    && socket.sip_send_to(&response, peer).is_err()
                                {
                                    *proxy_send_errors = proxy_send_errors.saturating_add(1);
                                }
                                continue;
                            }
                        };
                        let now_seconds = clock_start.elapsed().as_secs();
                        if !registrar.source_active(
                            &fields.source_aor,
                            fields.caller_contact_uri,
                            peer,
                            now_seconds,
                        ) {
                            if let Ok(response) = message.local_response(403, "Forbidden")
                                && (!received_udp || response.len() <= size)
                                && socket.sip_send_to(&response, peer).is_err()
                            {
                                *proxy_send_errors = proxy_send_errors.saturating_add(1);
                            }
                            continue;
                        }
                        let remote = relay.filter(|r| r.routes.owns(&fields.recipient_aor));
                        let candidate = remote.and_then(|r| {
                            r.lookup(
                                registrar,
                                &fields.source_aor,
                                &fields.recipient_aor,
                                now_seconds,
                            )
                        });
                        let unavailable = if remote.is_some() {
                            candidate.is_none()
                        } else {
                            registrar
                                .resolve(&fields.recipient_aor, now_seconds)
                                .is_none()
                        };
                        if unavailable {
                            if let Ok(response) = message.local_response(404, "Not Found")
                                && (!received_udp || response.len() <= size)
                                && socket.sip_send_to(&response, peer).is_err()
                            {
                                *proxy_send_errors = proxy_send_errors.saturating_add(1);
                            }
                            continue;
                        }
                        let admission = ksip_transaction::RegisteredAdmission {
                            source_aor: fields.source_aor,
                            source_contact: fields.caller_contact_uri.to_owned(),
                            recipient_aor: fields.recipient_aor,
                        };
                        let now = elapsed_ms(*clock_start);
                        let mut outcome = if received_udp {
                            let Some(proof) = registrar.received_udp_proof(
                                &admission.source_aor,
                                &admission.source_contact,
                                peer,
                                &admission.recipient_aor,
                                generations.active().id,
                                now_seconds,
                            ) else {
                                continue;
                            };
                            engine.receive_registered_received(message.clone(), proof, now)
                        } else {
                            engine.receive_registered(message.clone(), peer, admission, now)
                        };
                        if let (Some(relay), Some(candidate)) = (remote, candidate)
                            && let Some((id, revision)) =
                                outcome.actions.iter().find_map(|action| match action {
                                    ksip_transaction::Action::Route { id, revision, .. } => {
                                        Some((*id, *revision))
                                    }
                                    _ => None,
                                })
                            && relay.routes.pin(engine, id, revision, candidate).is_none()
                        {
                            outcome.actions.retain(|action| {
                                !matches!(action, ksip_transaction::Action::Route { .. })
                            });
                            outcome.actions.extend(engine.complete_route(
                                id,
                                revision,
                                ksip_transaction::RouteDecision::Reply {
                                    status: 503,
                                    reason: "Service Unavailable".into(),
                                },
                                now,
                            ));
                        }
                        if outcome.handled {
                            *proxy_received = proxy_received.saturating_add(1);
                            if *proxy_received == 1 || proxy_received.is_multiple_of(1024) {
                                logger.emit(
                                    Level::Info,
                                    "SIP",
                                    Some("INVITE"),
                                    "Proxy datagram processed",
                                    &[
                                        ("bytes", (size as u64).into()),
                                        ("received", (*proxy_received).into()),
                                    ],
                                );
                            }
                        }
                        drive_actions(
                            engine,
                            dispatch,
                            socket,
                            outcome.actions,
                            now,
                            proxy_send_errors,
                        );
                        continue;
                    }
                }
                let started = Instant::now();
                let decision =
                    if let (Some(route_uri), Some(pool)) = (route_uri.as_deref(), pool.as_ref()) {
                        match parsed.map_or(Ingress::Drop, |message| {
                            let health = config.as_ref().and_then(|c| {
                                c.proxy
                                    .as_ref()
                                    .filter(|p| p.trusted_health_options)
                                    .map(|p| (p.trusted_ingress, c.domain.as_str()))
                            });
                            app::classify_with_health(message, route_uri, peer, health)
                        }) {
                            Ingress::Route(job) => {
                                pool.stats.received.fetch_add(1, Ordering::Relaxed);
                                if config
                                    .as_ref()
                                    .and_then(|c| c.proxy.as_ref())
                                    .is_some_and(|p| peer != p.trusted_ingress)
                                {
                                    pool.stats.dropped.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                pool.submit(job, socket);
                                continue;
                            }
                            Ingress::Reply(response) => {
                                pool.stats.received.fetch_add(1, Ordering::Relaxed);
                                if socket.sip_send_to(&response, peer).is_err() {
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
                        parsed.map_or(
                            ksip::Decision {
                                outcome: Outcome::Invalid,
                                response: None,
                            },
                            |message| process_message(&message),
                        )
                    };
                metrics.record(decision.outcome);
                if let Some(response) = decision.response
                    && socket.sip_send_to(&response, peer).is_err()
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
                            ("proxy_send_errors", (*proxy_send_errors).into()),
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
}

fn shutdown(state: LoopState) {
    let LoopState {
        stopping,
        cdr,
        #[cfg(feature = "browser-edge")]
        web,
        stream_servers,
        registrar,
        registrar_received,
        registrar_send_errors,
        proxy_workers,
        services,
        proxy_received,
        proxy_send_errors,
        pool,
        metrics,
        admission,
        logger,
        ..
    } = state;
    stopping.store(true, Ordering::Release);
    if let Some(accounting) = cdr {
        match accounting.finish_clean() {
            Ok(()) => logger.emit(Level::Info, "SIP", None, "CDR run closed cleanly", &[]),
            Err(_) => logger.emit(
                Level::Error,
                "SIP",
                None,
                "CDR reconciliation required before restart",
                &[],
            ),
        }
    }
    let c = admission.counters;
    logger.emit(
        Level::Info,
        "SIP",
        None,
        "UDP admission counters",
        &[
            ("admitted", c.admitted.into()),
            ("correlated", c.correlated.into()),
            ("source_limited", c.source_limited.into()),
            ("global_limited", c.global_limited.into()),
            ("table_full", c.table_full.into()),
            ("preparse_limited", c.preparse_limited.into()),
            ("correlated_limited", c.correlated_limited.into()),
        ],
    );
    drop(services);
    #[cfg(feature = "browser-edge")]
    if let Some(web) = web {
        web.listeners.join();
    }
    if let Some(servers) = stream_servers {
        servers.join();
    }
    if registrar.is_some() {
        logger.emit(
            Level::Info,
            "SIP",
            None,
            "Registrar counters",
            &[
                ("received", registrar_received.into()),
                ("send_errors", registrar_send_errors.into()),
            ],
        );
    }
    let proxy_stats = proxy_workers
        .as_ref()
        .map(|workers| Arc::clone(&workers.stats));
    drop(proxy_workers);
    if let Some(stats) = proxy_stats {
        logger.emit(
            Level::Info,
            "SIP",
            None,
            "Proxy counters",
            &[
                ("received", proxy_received.into()),
                (
                    "queue_full",
                    stats.queue_full.load(Ordering::Relaxed).into(),
                ),
                ("late", stats.late.load(Ordering::Relaxed).into()),
                (
                    "lost_completions",
                    stats.lost_completions.load(Ordering::Relaxed).into(),
                ),
                ("send_errors", proxy_send_errors.into()),
            ],
        );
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
            ("proxy_send_errors", proxy_send_errors.into()),
        ],
    );
}

fn normalize_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map_or(std::net::IpAddr::V6(ip), std::net::IpAddr::V4),
        ip => ip,
    }
}
fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}
fn recover_or_fail(
    engine: &mut ksip_transaction::Engine,
    dispatch: Dispatch<'_>,
    result: proxy::Completion,
    now: u64,
    logger: &Logger,
) -> Vec<ksip_transaction::Action> {
    let failure = |engine: &mut ksip_transaction::Engine| {
        engine.complete_route(
            result.id,
            result.revision,
            ksip_transaction::RouteDecision::Failed,
            now,
        )
    };
    if result.started_at.elapsed() >= Duration::from_millis(500) || result.admission.is_some() {
        return failure(engine);
    }
    let Some(fallback) = result.fallback else {
        return failure(engine);
    };
    let Some(ksip_transaction::Action::Route {
        id,
        revision,
        message,
        peer,
        admission: None,
    }) = engine.begin_recovery(result.id, result.revision, result.generation.id, now)
    else {
        return failure(engine);
    };
    let generation_id = result.generation.id;
    let queued_at = Instant::now();
    let job = proxy::Job {
        web: None,
        id,
        revision,
        message,
        peer,
        admission: None,
        queued_at,
        started_at: result.started_at,
        generation: result.generation,
        executor: fallback,
        fallback: None,
        resume: None,
    };
    if let Err((id, revision)) = dispatch.workers.submit_route(job, engine, now) {
        return engine.complete_route(id, revision, ksip_transaction::RouteDecision::Failed, now);
    }
    logger.emit(
        Level::Info,
        "SIP",
        None,
        "Routing fallback started",
        &[("generation", generation_id.into())],
    );
    Vec::new()
}
#[derive(Clone, Copy)]
struct Dispatch<'a> {
    cluster_routes: Option<replica::Relay<'a>>,
    workers: &'a proxy::Workers,
    generations: &'a Manager,
    reload: Option<&'a crate::reload::Controller>,
    media: Option<&'a RefCell<ksip::media::Coordinator>>,
    logger: &'a Logger,
    media_failures: &'a Cell<u64>,
    stream_flows: &'a RefCell<HashMap<SocketAddr, StreamFlow>>,
}
fn drive_actions(
    engine: &mut ksip_transaction::Engine,
    dispatch: Dispatch<'_>,
    socket: &UdpSocket,
    actions: Vec<ksip_transaction::Action>,
    now: u64,
    send_errors: &mut u64,
) {
    drive_admitted(engine, dispatch, socket, actions, now, send_errors, None)
}
fn drive_admitted(
    engine: &mut ksip_transaction::Engine,
    dispatch: Dispatch<'_>,
    socket: &UdpSocket,
    actions: Vec<ksip_transaction::Action>,
    now: u64,
    send_errors: &mut u64,
    mut web: Option<(Box<registration::WebProof>, SocketAddr)>,
) {
    let mut actions = VecDeque::from(actions);
    dispatch.workers.cancel_stale(engine, now);
    while let Some(action) = actions.pop_front() {
        match action {
            ksip_transaction::Action::Media(work) => {
                let id = work.id;
                let revision = work.revision;
                let generation = work.generation;
                let phase = work.phase;
                let result = dispatch.media.ok_or(()).and_then(|media| {
                    media
                        .borrow_mut()
                        .begin_native(engine, &work, now)
                        .map_err(|_| ())
                });
                match result {
                    Ok(completions) => {
                        for completion in completions {
                            actions.extend(complete_media(engine, completion, now));
                        }
                    }
                    Err(()) => {
                        actions.extend(engine.complete_media(
                            id,
                            revision,
                            generation,
                            phase,
                            Err(()),
                            now,
                        ));
                        if phase == ksip_transaction::MediaPhase::Delete {
                            actions.push_back(ksip_transaction::Action::MediaFailure {
                                id,
                                revision,
                                phase,
                            });
                        }
                    }
                }
            }
            ksip_transaction::Action::MediaFailure { .. } => {
                let count = dispatch.media_failures.get().saturating_add(1);
                dispatch.media_failures.set(count);
                if count == 1 || count.is_multiple_of(1024) {
                    dispatch.logger.emit(
                        Level::Warn,
                        "SIP",
                        None,
                        "Media control failed",
                        &[("count", count.into())],
                    );
                }
            }
            ksip_transaction::Action::Send { peer, bytes } => {
                let flows = dispatch.stream_flows.borrow();
                let failed = match engine.resolve_send(peer, bytes) {
                    ksip_transaction::flow::Send::Datagram { peer, bytes } => {
                        if let Some(relay) = dispatch.cluster_routes
                            && relay.peer() == peer
                        {
                            relay.submit(engine, bytes).is_none()
                        } else {
                            socket.sip_send_to(&bytes, peer).is_err()
                        }
                    }
                    ksip_transaction::flow::Send::Reliable { endpoint, bytes } => flows
                        .get(&peer)
                        .is_none_or(|flow| flow.endpoint(peer) != endpoint || !flow.send(bytes)),
                };
                if failed {
                    *send_errors = send_errors.saturating_add(1);
                }
            }
            ksip_transaction::Action::Route {
                id,
                revision,
                message,
                peer,
                admission,
            } => {
                let Some(generation) = engine
                    .transaction_generation(id)
                    .and_then(|id| dispatch.generations.get(id))
                else {
                    actions.extend(engine.complete_route(
                        id,
                        revision,
                        ksip_transaction::RouteDecision::Failed,
                        now,
                    ));
                    continue;
                };
                let fallback = if admission.is_none() {
                    dispatch
                        .reload
                        .and_then(|reload| reload.fallback_for(generation.id))
                } else {
                    None
                };
                let submitted_at = Instant::now();
                let job = proxy::Job {
                    web: web.take(),
                    id,
                    revision,
                    message,
                    peer,
                    queued_at: submitted_at,
                    started_at: submitted_at,
                    admission,
                    executor: Arc::clone(&generation),
                    generation,
                    fallback,
                    resume: None,
                };
                if let Err((id, revision)) = dispatch.workers.submit_route(job, engine, now) {
                    actions.extend(engine.complete_route(
                        id,
                        revision,
                        ksip_transaction::RouteDecision::Failed,
                        now,
                    ));
                }
            }
        }
    }
}

#[cfg(all(test, feature = "dns-pin"))]
mod dispatcher_guard_tests {
    use super::*;
    #[test]
    fn edited_relay_uses_dns_and_dispatcher_guards() {
        let message = ksip_sip::Message::parse_datagram(
            b"INVITE sip:100@lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-test\r\nFrom: <sip:a@lab.invalid>;tag=a\r\nTo: <sip:100@lab.invalid>\r\nCall-ID: lab\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n",
            &ParseLimits::default(),
        ).unwrap();
        let edited = ksip_transaction::RouteDecision::EditedRelay {
            uri: "sip:100@asterisk.invalid".into(),
            edited: ksip_transaction::edited_relay::StagedRequest(message),
            generation: 1,
        };
        let now = Instant::now();
        assert!(is_guarded_relay(&edited));
        assert!(dns_relay_denied(&edited, Some(now), now));
        assert!(!dns_relay_denied(
            &edited,
            Some(now + Duration::from_secs(1)),
            now
        ));
        assert!(!dns_relay_denied(&edited, None, now));
        let denial = ksip_transaction::RouteDecision::Reply {
            status: 403,
            reason: "Forbidden".into(),
        };
        assert!(!is_guarded_relay(&denial));
        assert!(!dns_relay_denied(&denial, Some(now), now));
    }
}
