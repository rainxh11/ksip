//! Dedicated registration profile. The PBX socket belongs exclusively to the
//! client transaction owner. No datagram enters the default UDP routing path.
mod call_path;
mod command_http;
mod feature;
mod mobile;
mod park_host;
mod park_path;
mod routes;
mod topology;
use ksip::{
    access::{device, policy, secrets},
    introspection,
    logging::{Level, Logger},
    push,
    ws_access::{AccessIncoming, Incoming, ListenerKind, Registry, WebSocketServers},
    ws_upstream::{self as upstream, Begin, Coordinator, Event},
};
use ksip_registrar::Registrar;
use ksip_transaction::flow::{Endpoint, FlowId, ReliableTransport};
use std::{
    net::UdpSocket,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Failure = Box<dyn std::error::Error>;

fn deny_subscription(message: &ksip_sip::Message) -> Option<Option<Vec<u8>>> {
    let fields = message.transaction_fields().ok()?;
    if fields.cseq_method != "SUBSCRIBE" {
        return None;
    }
    Some(
        if matches!(message.start_line(), ksip_sip::StartLine::Request { .. }) {
            message.local_response(403, "Forbidden").ok()
        } else {
            None
        },
    )
}

#[test]
fn subscription_requests_are_denied_and_responses_are_not_answered() {
    let raw = "SUBSCRIBE sip:100@local.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-1\r\nFrom: <sip:a@local.invalid>;tag=a\r\nTo: <sip:100@local.invalid>\r\nCall-ID: denial-test\r\nCSeq: 1 SUBSCRIBE\r\nEvent: presence\r\nContent-Length: 0\r\n\r\n";
    let request = ksip_sip::Message::parse_datagram(raw.as_bytes(), &Default::default()).unwrap();
    let response = deny_subscription(&request).unwrap().unwrap();
    assert!(response.starts_with(b"SIP/2.0 403 Forbidden\r\n"));
    let response = ksip_sip::Message::parse_datagram(&response, &Default::default()).unwrap();
    assert!(matches!(deny_subscription(&response), Some(None)));
}

#[cfg(test)]
fn hold_offline_results() -> bool {
    std::env::var_os("KSIP_RACE_SERVER_CONFIG")
        .is_some_and(|path| Path::new(&path).with_file_name("hold-offline").exists())
}

// The fixture starts a second copy of this test executable. Only its
// offline result queue can be paused. All normal timers keep running.
#[cfg(test)]
#[test]
#[ignore = "isolated Docker loopback and a compiled parking policy required"]
fn registration_admission_race() -> Result<(), Failure> {
    if let Ok(path) = std::env::var("KSIP_RACE_SERVER_CONFIG") {
        return crate::server::run_with_args(["--config".into(), path].into_iter());
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let result = std::process::Command::new("python3")
        .current_dir(root)
        .args(["-Bu", "lab/parking/registration_race_wire.py"])
        .arg(std::env::current_exe()?)
        .arg(std::env::var("KSIP_RACE_COMPONENT")?)
        .status()?;
    assert!(result.success(), "admission race fixture exited {result}");
    Ok(())
}

#[cfg(test)]
#[test]
#[ignore = "isolated Docker loopback, compiled deferred policy and native retention timers"]
fn deferred_churn_drain() -> Result<(), Failure> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let result = std::process::Command::new("python3")
        .current_dir(root)
        .args(["-Bu", "lab/parking/deferred_churn_wire.py", "--drain"])
        .arg(std::env::current_exe()?)
        .arg(std::env::var("KSIP_RACE_LIVE_COMPONENT")?)
        .status()?;
    assert!(
        result.success(),
        "deferred resource fixture exited {result}"
    );
    Ok(())
}

// Log once at startup and once when each new high-water mark is reached.
// A temporary cancellation hold must not cause a stream of repeated alerts.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum JournalPressure {
    Normal,
    High,
    Critical,
    NoWakeSpace,
    Failed,
}

impl JournalPressure {
    fn measure(usage: push::journal::Usage) -> Self {
        if usage.failed {
            return Self::Failed;
        }
        if !usage.has_wake_space() {
            return Self::NoWakeSpace;
        }
        let used = (usage.records + usage.held) * 100;
        let bytes = usage.limit as u64 * 129;
        if used >= 95 * usage.limit || usage.bytes_available * 100 <= 5 * bytes {
            Self::Critical
        } else if used >= 80 * usage.limit || usage.bytes_available * 100 <= 20 * bytes {
            Self::High
        } else {
            Self::Normal
        }
    }

    fn report(logger: &Logger, peak: &mut Option<Self>, usage: push::journal::Usage) {
        let pressure = Self::measure(usage);
        if peak.is_some_and(|previous| pressure <= previous) {
            return;
        }
        *peak = Some(pressure);
        let (level, message) = match pressure {
            Self::Normal => (Level::Info, "Push journal ready"),
            Self::High => (Level::Warn, "Push journal at 80 percent"),
            Self::Critical => (Level::Warn, "Push journal at 95 percent"),
            Self::NoWakeSpace => (Level::Error, "Push journal cannot reserve another wake"),
            Self::Failed => (Level::Error, "Push journal write failed"),
        };
        logger.emit(
            level,
            "SIPWS",
            None,
            message,
            &[
                ("records", (usage.records as u64).into()),
                ("held", (usage.held as u64).into()),
                ("limit", (usage.limit as u64).into()),
                ("bytes_available", usage.bytes_available.into()),
            ],
        );
    }
}

#[test]
fn journal_pressure_tracks_both_capacity_limits_and_write_failure() {
    use JournalPressure::*;
    let mut usage = push::journal::Usage {
        records: 7999,
        held: 0,
        limit: 10000,
        bytes_available: 300000,
        failed: false,
    };
    assert!(JournalPressure::measure(usage) == Normal);
    usage.held = 1;
    assert!(JournalPressure::measure(usage) == High);
    usage.records = 9499;
    assert!(JournalPressure::measure(usage) == Critical);
    usage.records = 0;
    usage.bytes_available = 258000;
    assert!(JournalPressure::measure(usage) == High);
    usage.bytes_available = 64500;
    assert!(JournalPressure::measure(usage) == Critical);
    usage.bytes_available = 141;
    assert!(JournalPressure::measure(usage) == NoWakeSpace);
    usage.failed = true;
    assert!(JournalPressure::measure(usage) == Failed);
}

const COUNTER_LOG_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Default)]
struct SnapshotLogState<T> {
    last: T,
    last_at: Option<Duration>,
}
impl<T: Copy + PartialEq> SnapshotLogState<T> {
    fn changed(&mut self, current: T, now: Duration, final_snapshot: bool) -> bool {
        if current == self.last
            || (!final_snapshot
                && self
                    .last_at
                    .is_some_and(|last| now.saturating_sub(last) < COUNTER_LOG_INTERVAL))
        {
            return false;
        }
        self.last = current;
        self.last_at = Some(now);
        true
    }
}

#[derive(Default)]
struct FlowCloseReporter {
    ws: SnapshotLogState<ksip_ws_edge::native::CloseSnapshot>,
    wss: SnapshotLogState<ksip_ws_edge::native::CloseSnapshot>,
}
impl FlowCloseReporter {
    fn report(
        &mut self,
        logger: &Logger,
        kind: ListenerKind,
        snapshot: ksip_ws_edge::native::CloseSnapshot,
        now: Duration,
        final_snapshot: bool,
    ) {
        let (state, label) = match kind {
            ListenerKind::Ws => (&mut self.ws, "WS"),
            ListenerKind::Wss => (&mut self.wss, "WSS"),
        };
        if !state.changed(snapshot, now, final_snapshot) {
            return;
        }
        logger.emit(
            Level::Info,
            "SIPWS",
            Some(label),
            if final_snapshot {
                "Flow close counters final"
            } else {
                "Flow close counters"
            },
            &[
                ("peer_normal", snapshot.peer_normal.into()),
                ("peer_protocol", snapshot.peer_protocol.into()),
                ("peer_other", snapshot.peer_other.into()),
                ("abrupt", snapshot.abrupt.into()),
                ("read_io", snapshot.read_io.into()),
                ("write_io", snapshot.write_io.into()),
                ("protocol", snapshot.protocol.into()),
                ("capacity", snapshot.capacity.into()),
                ("invalid_sip", snapshot.invalid_sip.into()),
                ("event_queue", snapshot.event_queue.into()),
                ("output_closed", snapshot.output_closed.into()),
                ("rate_limit", snapshot.rate_limit.into()),
                ("shutdown", snapshot.shutdown.into()),
                ("other", snapshot.other.into()),
            ],
        );
    }
}

#[derive(Default)]
struct HandshakeReporter {
    ws: SnapshotLogState<ksip_ws_edge::native::HandshakeSnapshot>,
    wss: SnapshotLogState<ksip_ws_edge::native::HandshakeSnapshot>,
}
impl HandshakeReporter {
    fn report(
        &mut self,
        logger: &Logger,
        kind: ListenerKind,
        mut snapshot: ksip_ws_edge::native::HandshakeSnapshot,
        now: Duration,
        final_snapshot: bool,
    ) {
        // Flow closures have their own change detection and coalescing clock.
        snapshot.closed = Default::default();
        let (state, label) = match kind {
            ListenerKind::Ws => (&mut self.ws, "WS"),
            ListenerKind::Wss => (&mut self.wss, "WSS"),
        };
        if !state.changed(snapshot, now, final_snapshot) {
            return;
        }
        logger.emit(
            Level::Info,
            "SIPWS",
            Some(label),
            if final_snapshot {
                "Handshake counters final"
            } else {
                "Handshake counters"
            },
            &[
                ("accepted", snapshot.accepted.into()),
                ("upgraded", snapshot.upgraded.into()),
                ("rejected", snapshot.rejected.into()),
                (
                    "timeout_or_interrupted",
                    snapshot.timeout_or_interrupted.into(),
                ),
                ("invalid", snapshot.invalid.into()),
                ("invalid_http_parse", snapshot.invalid_http_parse.into()),
                ("invalid_http_format", snapshot.invalid_http_format.into()),
                ("invalid_key", snapshot.invalid_key.into()),
                (
                    "invalid_missing_headers",
                    snapshot.invalid_missing_headers.into(),
                ),
                ("invalid_incomplete", snapshot.invalid_incomplete.into()),
                ("invalid_junk", snapshot.invalid_junk.into()),
                ("invalid_capacity", snapshot.invalid_capacity.into()),
                ("invalid_attack", snapshot.invalid_attack.into()),
                ("invalid_utf8", snapshot.invalid_utf8.into()),
                ("invalid_other", snapshot.invalid_other.into()),
                ("io_failure", snapshot.io_failure.into()),
                ("other_failure", snapshot.other_failure.into()),
                ("capacity_saturation", snapshot.capacity_saturation.into()),
                ("accept_failure", snapshot.accept_failure.into()),
                ("worker_start_failure", snapshot.worker_start_failure.into()),
                ("post_upgrade_failure", snapshot.post_upgrade_failure.into()),
            ],
        );
    }
}

#[test]
fn handshake_reports_are_per_listener_rate_limited_and_final_only_on_change() {
    use ksip_ws_edge::native::HandshakeSnapshot;
    let mut reports = HandshakeReporter::default();
    let first = HandshakeSnapshot {
        accepted: 1,
        ..Default::default()
    };
    let second = HandshakeSnapshot {
        accepted: 2,
        ..Default::default()
    };
    let third = HandshakeSnapshot {
        accepted: 3,
        ..Default::default()
    };
    assert!(
        !reports
            .ws
            .changed(HandshakeSnapshot::default(), Duration::ZERO, false)
    );
    assert!(reports.ws.changed(first, Duration::ZERO, false));
    assert!(
        !reports
            .ws
            .changed(second, Duration::from_millis(14_999), false)
    );
    assert!(reports.wss.changed(first, Duration::from_secs(1), false));
    assert!(reports.ws.changed(second, Duration::from_secs(15), false));
    assert!(!reports.ws.changed(second, Duration::from_secs(15), false));
    assert!(reports.ws.changed(third, Duration::from_secs(16), true));
    assert!(!reports.ws.changed(third, Duration::from_secs(16), true));
    let reason_only = HandshakeSnapshot {
        invalid_attack: 1,
        ..third
    };
    assert!(
        !reports
            .ws
            .changed(reason_only, Duration::from_secs(30), false)
    );
    assert!(
        reports
            .ws
            .changed(reason_only, Duration::from_secs(31), false)
    );
}

#[test]
fn flow_close_reports_keep_listener_clocks_independent() {
    use ksip_ws_edge::native::CloseSnapshot;
    let mut closes = FlowCloseReporter::default();
    let mut snapshot = CloseSnapshot::default();
    assert!(!closes.ws.changed(snapshot, Duration::ZERO, false));
    snapshot.peer_normal = 1;
    assert!(closes.ws.changed(snapshot, Duration::from_secs(1), false));
    snapshot.abrupt = 1;
    assert!(
        !closes
            .ws
            .changed(snapshot, Duration::from_millis(15_999), false)
    );
    assert!(closes.wss.changed(snapshot, Duration::from_secs(2), false));
    assert!(closes.ws.changed(snapshot, Duration::from_secs(16), false));
    assert!(!closes.ws.changed(snapshot, Duration::from_secs(31), false));
    snapshot.shutdown = 1;
    assert!(!closes.ws.changed(snapshot, Duration::from_secs(17), false));
    assert!(closes.ws.changed(snapshot, Duration::from_secs(17), true));
    assert!(!closes.ws.changed(snapshot, Duration::from_secs(17), true));
    assert_eq!(
        closes.wss.last,
        CloseSnapshot {
            peer_normal: 1,
            abrupt: 1,
            ..Default::default()
        }
    );
}

#[test]
fn flow_close_reports_emit_independent_coalesced_and_final_logs() {
    use ksip_ws_edge::native::{CloseSnapshot, HandshakeSnapshot};
    const CHILD: &str = "KSIP_TEST_FLOW_CLOSE_LOG_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let logger = Logger::from_env().expect("synthetic logger configuration");
        let mut handshakes = HandshakeReporter::default();
        let mut closes = FlowCloseReporter::default();
        let mut snapshot = HandshakeSnapshot {
            accepted: 1,
            closed: CloseSnapshot {
                peer_normal: 1,
                peer_protocol: 2,
                peer_other: 3,
                abrupt: 4,
                read_io: 5,
                write_io: 6,
                protocol: 7,
                capacity: 8,
                invalid_sip: 9,
                event_queue: 10,
                output_closed: 11,
                rate_limit: 12,
                shutdown: 13,
                other: 14,
            },
            ..Default::default()
        };
        for kind in [ListenerKind::Ws, ListenerKind::Wss] {
            closes.report(
                &logger,
                kind,
                CloseSnapshot::default(),
                Duration::ZERO,
                false,
            );
            handshakes.report(&logger, kind, snapshot, Duration::ZERO, false);
            closes.report(&logger, kind, snapshot.closed, Duration::ZERO, false);
        }
        snapshot.closed.abrupt = 15;
        handshakes.report(
            &logger,
            ListenerKind::Ws,
            snapshot,
            Duration::from_secs(15),
            false,
        );
        closes.report(
            &logger,
            ListenerKind::Ws,
            snapshot.closed,
            Duration::from_millis(14_999),
            false,
        );
        closes.report(
            &logger,
            ListenerKind::Ws,
            snapshot.closed,
            Duration::from_secs(15),
            false,
        );
        snapshot.accepted = 2;
        handshakes.report(
            &logger,
            ListenerKind::Ws,
            snapshot,
            Duration::from_secs(15),
            false,
        );
        snapshot.closed.shutdown = 16;
        for _ in 0..2 {
            handshakes.report(
                &logger,
                ListenerKind::Ws,
                snapshot,
                Duration::from_secs(16),
                true,
            );
            closes.report(
                &logger,
                ListenerKind::Ws,
                snapshot.closed,
                Duration::from_secs(16),
                true,
            );
        }
        return;
    }
    // Capture a separate test process so global logger environment and stderr
    // cannot interfere with other concurrently executing native tests.
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "flow_close_reports_emit_independent_coalesced_and_final_logs",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env("NO_COLOR", "1")
        .env("KSIP_LOG_COLOR", "never")
        .env("CONSOLE_LOG_SHOW_EXTRA_FIELDS", "false")
        .output()
        .expect("run synthetic log fixture");
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 aggregate output");
    let lines: Vec<_> = stderr.lines().collect();
    assert_eq!(lines.len(), 7, "{stderr}");
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("Handshake counters"))
            .count(),
        3
    );
    let close_lines: Vec<_> = lines
        .iter()
        .filter(|line| line.contains("Flow close counters"))
        .collect();
    assert_eq!(close_lines.len(), 4, "{stderr}");
    assert_eq!(
        close_lines
            .iter()
            .filter(|line| line.contains("| WS Flow close counters"))
            .count(),
        3
    );
    assert_eq!(
        close_lines
            .iter()
            .filter(|line| line.contains("| WSS Flow close counters"))
            .count(),
        1
    );
    let final_lines: Vec<_> = close_lines
        .iter()
        .filter(|line| line.contains("Flow close counters final"))
        .collect();
    assert_eq!(final_lines.len(), 1);
    for field in [
        "peer_normal=1",
        "peer_protocol=2",
        "peer_other=3",
        "abrupt=15",
        "read_io=5",
        "write_io=6",
        "protocol=7",
        "capacity=8",
        "invalid_sip=9",
        "event_queue=10",
        "output_closed=11",
        "rate_limit=12",
        "shutdown=16",
        "other=14",
    ] {
        assert!(
            final_lines[0].split_whitespace().any(|word| word == field),
            "missing {field}: {stderr}"
        );
    }
    assert!(!stderr.contains("[redacted]"));
    assert!(!stderr.contains('\u{1b}'));
}

fn wall_time() -> Result<u64, Failure> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

/// Only static host reasons enter this table. A repeated failure on one
/// dialog must not suppress the first diagnostic for a different fault.
#[derive(Default)]
struct CallErrors {
    total: u64,
    reasons: std::collections::BTreeMap<&'static str, u64>,
}
impl CallErrors {
    fn sample_count(&mut self, reason: &'static str, amount: u64) -> Option<u64> {
        if amount == 0 {
            return None;
        }
        self.total = self.total.saturating_add(amount);
        let count = self.reasons.entry(reason).or_default();
        let previous = *count;
        *count = count.saturating_add(amount);
        (previous == 0 || previous.ilog2() != count.ilog2()).then_some(*count)
    }
    fn sample(&mut self, reason: &'static str) -> Option<u64> {
        self.sample_count(reason, 1)
    }
    fn report_registration(&mut self, logger: &Logger, reason: &'static str, amount: u64) {
        if let Some(count) = self.sample_count(reason, amount) {
            logger.emit(
                Level::Warn,
                "SIPWS",
                None,
                reason,
                &[
                    ("registration_errors", self.total.into()),
                    ("reason_count", count.into()),
                ],
            );
        }
    }
    fn report(&mut self, logger: &Logger, reason: &'static str) {
        if let Some(count) = self.sample(reason) {
            logger.emit(
                Level::Warn,
                "SIPWS",
                None,
                reason,
                &[
                    ("call_errors", self.total.into()),
                    ("reason_count", count.into()),
                ],
            );
        }
    }
}

#[test]
fn different_call_failures_have_independent_sampling() {
    let mut errors = CallErrors::default();
    assert_eq!(errors.sample("denied"), Some(1));
    assert_eq!(errors.sample("denied"), Some(2));
    assert_eq!(errors.sample("timeout"), Some(1));
    assert_eq!(errors.sample("denied"), None);
    assert_eq!(errors.sample("denied"), Some(4));
    assert_eq!(errors.total, 5);
}

#[test]
fn registration_failure_batches_are_sampled_by_fixed_reason() {
    let mut errors = CallErrors::default();
    assert_eq!(errors.sample_count("invalid response", 0), None);
    assert_eq!(errors.sample_count("invalid response", 1), Some(1));
    assert_eq!(errors.sample_count("invalid response", 2), Some(3));
    assert_eq!(errors.sample_count("invalid response", 1), Some(4));
    assert_eq!(errors.sample_count("invalid response", 1), None);
    assert_eq!(errors.sample_count("retry failed", 1), Some(1));
    assert_eq!(errors.total, 6);
}

struct Owner {
    #[cfg(test)]
    last_park_counts: Option<[usize; 9]>,
    parking: Option<park_host::ParkHost>,
    pbx: std::net::SocketAddr,
    calls: Option<call_path::CallPath>,
    features: Option<feature::Feature>,
    call_errors: CallErrors,
    registration_errors: CallErrors,
    mobile: Option<mobile::Mobile>,
    effect_failures: u64,
    refresh: secrets::RefreshWorker,
    refresh_at: u64,
    refresh_interval: u64,
    upstream: Coordinator,
    policy: policy::PolicyWorker,
    flows: Registry,
    registrar: Registrar,
    devices: device::Store,
    sent_failures: u64,
    committed: u64,
    reload: Option<AccessReload>,
}

struct AccessReload {
    manager: ksip::generation::Manager,
    controller: crate::reload::Controller,
}

impl Owner {
    /// Publish only verified candidates before reading another access event.
    fn poll_reload(&mut self, logger: &Logger) -> Result<(), Failure> {
        let Some(reload) = &mut self.reload else {
            return Ok(());
        };
        let live = || {
            let mut live = self
                .parking
                .as_ref()
                .map_or_else(Vec::new, |owner| owner.live_generations());
            if let Some(features) = &self.features {
                live.extend(features.live_generations());
            }
            live
        };
        if reload
            .controller
            .poll_with(&mut reload.manager, live, logger)
            .is_some()
        {
            let generation = reload.manager.active();
            // A failed installation is fatal rather than routing a mixture of
            // generations after publication.
            self.policy
                .set_generation(generation.clone())
                .map_err(|_| "registration generation rejected")?;
            if let Some(calls) = &mut self.calls {
                calls.set_generation(generation.clone())?;
            }
            if let Some(features) = &self.features {
                features.set_generation(generation.clone())?;
            }
            if let Some(parking) = &mut self.parking {
                parking.set_generation(generation)?;
            }
        }
        Ok(())
    }
    fn with_parking(
        &mut self,
        logger: &Logger,
        wall: u64,
        operation: impl FnOnce(
            &mut park_host::ParkHost,
            &mut park_host::Context<'_>,
        ) -> Result<bool, &'static str>,
    ) -> bool {
        let (Some(park), Some(mobile)) = (&mut self.parking, &mut self.mobile) else {
            return false;
        };
        let mut context = park_host::Context {
            calls: self.calls.as_ref(),
            wall,
            upstream: &self.upstream,
            registrar: &mut self.registrar,
            devices: &mut self.devices,
            flows: &self.flows,
            mobile,
        };
        operation(park, &mut context).unwrap_or_else(|reason| {
            // Never replay a packet against another owner after an ambiguous result.
            self.call_errors.report(logger, reason);
            true
        })
    }
    fn with_calls(
        &mut self,
        logger: &Logger,
        operation: impl FnOnce(
            &mut call_path::CallPath,
            &mut call_path::Context<'_>,
        ) -> Result<(), &'static str>,
    ) {
        let Some(calls) = &mut self.calls else { return };
        let mut context = call_path::Context {
            upstream: &mut self.upstream,
            registrar: &mut self.registrar,
            devices: &mut self.devices,
            flows: &mut self.flows,
        };
        if let Err(reason) = operation(calls, &mut context) {
            self.call_errors.report(logger, reason);
        }
    }
    fn send(&mut self, id: std::num::NonZeroU64, bytes: Vec<u8>) {
        if self.flows.send(id, bytes).is_err() {
            self.sent_failures = self.sent_failures.saturating_add(1);
        }
    }

    fn disconnected(&mut self, id: std::num::NonZeroU64, now: u64) -> Result<(), Failure> {
        if let Some(features) = &mut self.features {
            features.disconnect(id);
        }
        if let Some(calls) = &mut self.calls {
            calls.disconnect(id);
        }
        if let Some(mobile) = &mut self.mobile {
            mobile.disconnect(id);
        }
        let event = self
            .upstream
            .disconnect(id, now, &mut self.registrar, &mut self.devices)
            .map_err(|_| "access flow invalidation failed")?;
        if let Some(park) = &mut self.parking {
            park.observe(&event);
        }
        Ok(())
    }

    fn incoming(&mut self, event: Incoming, now: u64) -> Result<(), Failure> {
        match event {
            Incoming::LocalOptions { id, message } => {
                if let Some(response) = ksip::process_message(&message).response {
                    self.send(id, response);
                }
            }
            Incoming::Disconnected { id } => self.disconnected(id, now)?,
            Incoming::Register {
                id,
                peer,
                secure,
                alive,
                message,
            } => {
                let reject = |code, reason| message.local_response(code, reason).ok();
                let generation = match self.policy.generation() {
                    Ok(generation) => generation,
                    Err(_) => {
                        if let Some(bytes) = reject(503, "Service Unavailable") {
                            self.send(id, bytes);
                        }
                        return Ok(());
                    }
                };
                let result = if let Some(mobile) = &mut self.mobile {
                    match mobile.prepare(&message, secure, now) {
                        Ok(meta) if !meta.has_wake() || self.parking.is_some() => {
                            let result = self.upstream.begin_pinned(
                                upstream::Ingress {
                                    flow: id,
                                    peer,
                                    secure,
                                    alive,
                                    original_digest: meta.original_digest,
                                    message: meta.message,
                                    push: meta.binding,
                                    mobile_device: meta.mobile_device,
                                },
                                now,
                                generation.clone(),
                            );
                            if let Ok(Begin::Pending(tx)) = result {
                                mobile
                                    .begin(tx, id, meta.ticket, now)
                                    .map_err(|_| "mobile transaction tracking failed")?;
                            }
                            result
                        }
                        Err(mobile::Error::Full) => Err(upstream::Error::Busy),
                        _ => Err(upstream::Error::Denied),
                    }
                } else {
                    match push::contact::parse(&message) {
                        Ok(meta)
                            if meta.binding.is_none()
                                && meta.wake.is_none()
                                && !matches!(
                                    meta.action,
                                    push::contact::BindingAction::Wildcard
                                ) =>
                        {
                            self.upstream.begin_pinned(
                                upstream::Ingress {
                                    flow: id,
                                    peer,
                                    secure,
                                    alive,
                                    original_digest: upstream::request_digest(&message),
                                    message: message.clone(),
                                    push: None,
                                    mobile_device: None,
                                },
                                now,
                                generation,
                            )
                        }
                        _ => Err(upstream::Error::Denied),
                    }
                };
                let response = match result {
                    Ok(Begin::Pending(_) | Begin::Duplicate) => None,
                    Ok(Begin::Cached(bytes)) => Some(bytes),
                    Err(upstream::Error::Denied) => reject(403, "Forbidden"),
                    Err(upstream::Error::Invalid) => reject(400, "Bad Request"),
                    Err(_) => reject(503, "Service Unavailable"),
                };
                if let Some(bytes) = response {
                    self.send(id, bytes);
                }
            }
        }
        Ok(())
    }

    fn apply(&mut self, event: Event, start: Instant) {
        match event {
            Event::Authorize {
                id,
                revision,
                deadline_ms,
                request,
                generation,
            } => {
                let deadline = start + Duration::from_millis(deadline_ms);
                if generation.is_none_or(|generation| {
                    self.policy
                        .submit_with_generation(id, revision, &request, deadline, generation)
                        .is_err()
                }) {
                    self.deny(id, revision);
                }
            }
            Event::Response { flow, bytes } => self.send(flow, bytes),
            Event::Committed { .. } => self.committed = self.committed.saturating_add(1),
            Event::Disconnected { .. } => {}
        }
    }

    fn deny(&mut self, id: u64, revision: u64) {
        if let Some(Event::Response { flow, bytes }) = self.upstream.deny(id, revision) {
            self.send(flow, bytes);
        }
    }

    fn service(
        &mut self,
        listeners: &WebSocketServers,
        mut first: Option<ksip_ws_edge::native::Event>,
        start: Instant,
        logger: &Logger,
    ) -> Result<(), Failure> {
        self.poll_reload(logger)?;
        let now = start.elapsed().as_millis() as u64;
        let wall = wall_time()?;
        for flow in self.flows.reap() {
            self.disconnected(flow, now)?;
        }
        for _ in 0..32 {
            let Some(event) = first.take().or_else(|| listeners.try_recv()) else {
                break;
            };
            match self.flows.ingest_access(event) {
                Some(AccessIncoming::Registration(incoming)) => self.incoming(incoming, now)?,
                Some(AccessIncoming::Call { id, message, .. }) => {
                    if self
                        .features
                        .as_ref()
                        .is_some_and(|f| f.handles_ws(id, &message))
                        && let (Some(features), Some(calls)) = (&mut self.features, &self.calls)
                    {
                        let mut ctx = call_path::Context {
                            upstream: &mut self.upstream,
                            registrar: &mut self.registrar,
                            devices: &mut self.devices,
                            flows: &mut self.flows,
                        };
                        features.receive_ws(id, message, calls, &mut ctx, now, wall);
                        continue;
                    }
                    if let Some(response) = deny_subscription(&message) {
                        if let Some(bytes) = response {
                            self.send(id, bytes);
                        }
                        continue;
                    }
                    if let Some(flow) = self.flows.flow(id) {
                        let endpoint = Endpoint::Reliable {
                            peer: flow.peer,
                            transport: if flow.secure {
                                ReliableTransport::Wss
                            } else {
                                ReliableTransport::Ws
                            },
                            id: FlowId::new(id.get()).expect("nonzero flow"),
                        };
                        if self.with_parking(logger, wall, |park, ctx| {
                            park.receive(ctx, message.clone(), endpoint, start, now)
                        }) {
                            continue;
                        }
                        self.with_calls(logger, |calls, ctx| {
                            calls.receive_ws(ctx, flow, message, start, now, wall)
                        });
                    }
                }
                None => {}
            }
        }
        // A rejected or unchanged file never extends the current lease.
        // The only file reader after startup is the dedicated refresh worker.
        if let Some(Ok(candidate)) = self
            .refresh
            .try_recv(wall)
            .map_err(|_| "access credential reader unavailable")?
        {
            let _ = self.upstream.replace_credentials(candidate, wall);
        }
        if wall >= self.refresh_at {
            match self.refresh.request(wall) {
                Ok(()) | Err(secrets::Error::Busy) => {}
                Err(_) => return Err("access credential refresh unavailable".into()),
            }
            self.refresh_at = wall.saturating_add(self.refresh_interval);
        }
        for event in self
            .upstream
            .poll_auth(now, wall)
            .map_err(|_| "access authentication failed")?
        {
            self.apply(event, start);
        }
        for _ in 0..32 {
            let Some(done) = self.policy.try_recv() else {
                break;
            };
            if !done.allow {
                self.deny(done.id, done.revision);
                continue;
            }
            match self.upstream.approve(
                done.id,
                done.revision,
                now,
                wall,
                &self.devices,
                &self.registrar,
            ) {
                Ok(Some(event)) => self.apply(event, start),
                Ok(None) => {}
                Err(_) => self.deny(done.id, done.revision),
            }
        }
        for mut event in self
            .upstream
            .poll_network(now, wall, &mut self.registrar, &mut self.devices)
            .map_err(|_| "access transaction processing failed")?
        {
            self.with_calls(logger, |calls, ctx| calls.observe(&event, ctx.flows));
            let observation = if let Some(mobile) = &mut self.mobile {
                match mobile.observe(
                    &mut event,
                    now,
                    wall,
                    &mut self.registrar,
                    &mut self.devices,
                    |id| self.flows.is_live(id),
                ) {
                    Ok(observation) => observation,
                    Err(_) => {
                        self.effect_failures = self.effect_failures.saturating_add(1);
                        mobile::Observation::Ignored
                    }
                }
            } else {
                mobile::Observation::Ignored
            };
            if let Some(park) = &mut self.parking {
                park.observe_registration(
                    &event,
                    matches!(observation, mobile::Observation::Ordinary),
                );
            }
            if let mobile::Observation::Wake(wake) = observation {
                self.with_parking(logger, wall, |park, ctx| {
                    park.wake(ctx, wake, start, now).map(|_| true)
                });
            }
            self.apply(event, start);
        }
        for (reason, count) in self.upstream.drain_diagnostics() {
            self.registration_errors
                .report_registration(logger, reason, count);
        }
        for message in self.upstream.drain_proxy() {
            let peer = Endpoint::Udp(self.pbx);
            if self.with_parking(logger, wall, |park, ctx| {
                park.receive(ctx, message.clone(), peer, start, now)
            }) {
                continue;
            }
            self.with_calls(logger, |calls, ctx| {
                calls.receive_pbx(ctx, message, start, now, wall)
            });
        }
        self.with_parking(logger, wall, |park, ctx| {
            park.service(ctx, start, now).map(|_| false)
        });
        if self.calls.is_some() {
            self.with_calls(logger, |calls, ctx| calls.service(ctx, start, now, wall));
        }
        if let (Some(features), Some(calls)) = (&mut self.features, &self.calls) {
            let mut ctx = call_path::Context {
                upstream: &mut self.upstream,
                registrar: &mut self.registrar,
                devices: &mut self.devices,
                flows: &mut self.flows,
            };
            features.service(calls, &mut ctx, now, wall);
        }
        {
            use push::publication::Outcome;
            for _ in 0..32 {
                let Some(mobile) = &mut self.mobile else {
                    break;
                };
                match mobile.poll(
                    now,
                    wall,
                    &mut self.registrar,
                    &mut self.devices,
                    |id| self.flows.is_live(id),
                    |key| {
                        self.parking
                            .as_ref()
                            .is_some_and(|p| p.effect_authorized(key, now))
                    },
                ) {
                    Ok(None) => break,
                    Ok(Some((key, outcome))) => {
                        if outcome != Outcome::Queued {
                            self.with_parking(logger, wall, |park, ctx| {
                                park.effect_completed(ctx, &key, outcome, now)
                                    .map(|_| false)
                            });
                        }
                        if !matches!(outcome, Outcome::Queued | Outcome::Completed) {
                            self.effect_failures = self.effect_failures.saturating_add(1);
                        }
                    }
                    Err(_) => {
                        self.effect_failures = self.effect_failures.saturating_add(1);
                        break;
                    }
                }
            }
        }
        #[cfg(test)]
        if let Some(park) = &self.parking {
            let counts = park.test_resource_counts();
            if self.last_park_counts != Some(counts) {
                self.last_park_counts = Some(counts);
                eprintln!("KSIP_TEST_PARK_COUNTS {counts:?}");
            }
        }
        Ok(())
    }
}

pub fn run(
    config: &ksip_config::Config,
    path: &Path,
    runtime: Arc<ksip_runtime::Runtime>,
    initialization: Arc<ksip_runtime::Initialization>,
    stopping: Arc<AtomicBool>,
    logger: &Logger,
) -> Result<(), Failure> {
    let profile = config.access.as_ref().ok_or("missing access profile")?;
    let secret =
        secrets::EnvSecrets::load(profile).map_err(|_| "invalid access secret reference")?;
    let mobile =
        mobile::Mobile::new(profile, &secret).map_err(|_| "invalid mobile publication settings")?;
    let mut parking =
        park_host::ParkHost::new(config, &secret, runtime.clone(), initialization.clone())?;
    let snapshot = secrets::Snapshot::load(path, profile, wall_time()?)
        .map_err(|_| "invalid access credential snapshot")?;
    let refresh_interval = (profile.credential_max_age_seconds / 3).clamp(1, 15);
    let refresh =
        secrets::RefreshWorker::new(path.to_owned(), Arc::new(profile.clone()), wall_time()?)
            .map_err(|_| "access credential reader failed")?;
    let auth = &profile.introspection;
    let adapter = introspection::Adapter::new(
        introspection::Config {
            endpoint: auth.endpoint,
            allowed_endpoints: vec![auth.endpoint],
            path: auth.path.clone(),
            tenant_header: auth.tenant_header.clone(),
            basic_secret_ref: auth.basic_secret_ref.clone(),
            issuer: auth.issuer.clone(),
            audience: auth.audience.clone(),
            timeout: Duration::from_millis(auth.timeout_ms),
            claims_source: introspection::ClaimsSource::Response,
        },
        &secret,
    )
    .map_err(|_| "invalid access introspection settings")?;
    let aors: Vec<_> = profile
        .accounts
        .iter()
        .map(|a| format!("sip:{}@{}", a.upstream_username, config.domain))
        .collect();
    let registrar = Registrar::new(
        ksip_registrar::Limits {
            max_aors: aors.len(),
            ..Default::default()
        },
        &aors.iter().map(String::as_str).collect::<Vec<_>>(),
    )
    .map_err(|_| "invalid access accounts")?;
    let upstream = Coordinator::new(
        upstream::Settings {
            domain: config.domain.clone(),
            parking_host: profile.push.as_ref().map(|p| p.parking_host.clone()),
            advertised: profile.advertised,
            upstream: profile.upstream,
            upstream_realm: profile.upstream_realm.clone(),
            capacity: profile.pending_capacity,
            registration_timeout_ms: profile.registration_timeout_ms,
            accounts: profile
                .accounts
                .iter()
                .map(|a| upstream::Account {
                    sip_user: a.sip_user.clone(),
                    identity_user: a.identity_name.clone(),
                    tenant: a.tenant_code.clone(),
                })
                .collect(),
        },
        UdpSocket::bind(config.listen)?,
        adapter,
        snapshot,
    )
    .map_err(|_| "invalid access transaction configuration")?;
    let mut calls = (!profile.dial_users.is_empty() || profile.feature_events.is_some())
        .then(|| call_path::CallPath::new(config, runtime.clone(), initialization.clone()))
        .transpose()?;
    let initial = ksip::generation::Generation::new(runtime.clone(), initialization.clone());
    let features = feature::Feature::new(config, &secret, runtime.clone(), initialization.clone())?;
    if let Some(features) = &features {
        features.set_generation(initial.clone())?;
    }
    let policy = policy::PolicyWorker::new(policy::Config {
        runtime,
        initialization,
        workers: config.workers,
        capacity: config.queue_capacity,
        domain: config.domain.clone(),
        upstream: profile.upstream,
        grant: true,
    })
    .map_err(|_| "access policy initialization failed")?;
    policy
        .set_generation(initial.clone())
        .map_err(|_| "access generation unavailable")?;
    if let Some(calls) = &mut calls {
        calls.set_generation(initial.clone())?;
    }
    if let Some(parking) = &mut parking {
        parking.set_generation(initial.clone())?;
    }
    let reload = if let Some(config) = &config.reload {
        let signal = Arc::new(AtomicBool::new(false));
        signal_hook::flag::register(signal_hook::consts::SIGHUP, signal.clone())?;
        logger.emit(
            Level::Info,
            "SIP",
            None,
            "Routing generation activated",
            &[("generation", initial.id.into())],
        );
        Some(AccessReload {
            manager: ksip::generation::Manager::new(initial.clone()),
            controller: crate::reload::Controller::new(
                config.clone(),
                initial.init.clone(),
                signal,
                initial,
            ),
        })
    } else {
        None
    };
    let mut owner = Owner {
        #[cfg(test)]
        last_park_counts: None,
        parking,
        pbx: profile.upstream,
        calls,
        features,
        call_errors: CallErrors::default(),
        registration_errors: CallErrors::default(),
        mobile,
        effect_failures: 0,
        refresh,
        refresh_interval,
        refresh_at: wall_time()?.saturating_add(refresh_interval),
        upstream,
        policy,
        registrar,
        flows: Registry::default(),
        devices: device::Store::new(profile.pending_capacity)
            .map_err(|_| "invalid device capacity")?,
        sent_failures: 0,
        committed: 0,
        reload,
    };
    let listeners = WebSocketServers::start(
        config.websocket.as_ref().ok_or("missing access listener")?,
        stopping.clone(),
        Arc::new(AtomicU64::new(1)),
    )?;
    logger.emit(
        Level::Info,
        "SIPWS",
        None,
        "Upstream registrar started",
        &[],
    );
    let start = Instant::now();
    let mut handshakes = HandshakeReporter::default();
    let mut flow_closes = FlowCloseReporter::default();
    let mut journal_peak = None;
    let mut first = None;
    let result = loop {
        if stopping.load(Ordering::Acquire) {
            break Ok(());
        }
        if let Some(mobile) = &owner.mobile {
            JournalPressure::report(logger, &mut journal_peak, mobile.journal_usage());
        }
        if let Err(error) = owner.service(&listeners, first, start, logger) {
            break Err(error);
        }
        for (kind, snapshot) in listeners.handshake_snapshots() {
            handshakes.report(logger, kind, snapshot, start.elapsed(), false);
            flow_closes.report(logger, kind, snapshot.closed, start.elapsed(), false);
        }
        // Preserve the timer and UDP poll bound, but wake promptly on a
        // browser response. The event counts towards the next 32-item batch.
        first = listeners.recv_timeout(Duration::from_millis(5));
    };
    stopping.store(true, Ordering::Release);
    for (kind, snapshot) in listeners.join_with_snapshots() {
        if let Some(snapshot) = snapshot {
            handshakes.report(logger, kind, snapshot, start.elapsed(), true);
            flow_closes.report(logger, kind, snapshot.closed, start.elapsed(), true);
        } else {
            let label = match kind {
                ListenerKind::Ws => "WS",
                ListenerKind::Wss => "WSS",
            };
            logger.emit(
                Level::Warn,
                "SIPWS",
                Some(label),
                "Handshake counters unavailable",
                &[("join_failure", 1_u64.into())],
            );
        }
    }
    logger.emit(
        Level::Info,
        "SIPWS",
        None,
        "Upstream registrar stopped",
        &[
            ("committed", owner.committed.into()),
            ("effect_errors", owner.effect_failures.into()),
            ("send_errors", owner.sent_failures.into()),
        ],
    );
    result
}
