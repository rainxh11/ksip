//! Independent OTLP/HTTP JSON exporter for trusted, isolated collection networks.
//! Only fixed event names, numeric facts and keyed identifiers reach the queue.
use crate::{Transport, config::Otel};
use ksip_sip::Message;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    io::{Read, Write},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering::*},
        mpsc::{self, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

static ACTIVE: RwLock<Option<Sender>> = RwLock::new(None);
static ENABLED: AtomicBool = AtomicBool::new(false);
static LOST: AtomicU64 = AtomicU64::new(0);
static SENT: AtomicU64 = AtomicU64::new(0);
static QUEUED: AtomicU64 = AtomicU64::new(0);

pub fn enabled() -> bool {
    ENABLED.load(Acquire)
}
pub(crate) fn metrics() -> String {
    format!(
        "ksip_otel_dropped {}\nksip_otel_accepted {}\nksip_otel_queued {}\n",
        LOST.load(Relaxed),
        SENT.load(Relaxed),
        QUEUED.load(Relaxed)
    )
}

#[derive(Clone, Copy, Default)]
pub struct Context {
    call: u128,
    trace: u128,
    branch: u64,
    dialog: u64,
}
#[derive(Clone, Copy)]
pub struct Binding<'a> {
    pub tenant: &'a str,
    pub device: u64,
    pub revision: u64,
}
#[derive(Clone, Copy, Default)]
pub struct Facts {
    pub owner_node: u64,
    pub owner_epoch: u64,
    pub flow_id: u64,
    pub transaction: u64,
    pub generation: u64,
    pub revision: u64,
    pub wait: u64,
    pub operation: u64,
    pub io_bytes: u64,
    pub io_outcome: u64,
    pub elapsed: Duration,
}
struct Event {
    ctx: Context,
    id: u64,
    name: &'static str,
    at: u64,
    queued: Instant,
    facts: Facts,
    binding: Option<u128>,
    transport: Option<Transport>,
    status: u16,
    method: Option<&'static str>,
}
struct Sender {
    sequence: AtomicU64,
    key: Arc<hmac::Key>,
    tx: SyncSender<Event>,
}
fn with_sender<T: Default>(action: impl FnOnce(&Sender) -> T) -> T {
    if !enabled() {
        return T::default();
    }
    if let Ok(lock) = ACTIVE.try_read()
        && let Some(sender) = lock.as_ref()
    {
        return action(sender);
    }
    LOST.fetch_add(1, Relaxed);
    T::default()
}
fn digest(key: &hmac::Key, parts: &[&[u8]]) -> u128 {
    let mut h = hmac::Context::with_key(key);
    for part in parts {
        h.update(&part.len().to_be_bytes());
        h.update(part)
    }
    u128::from_be_bytes(h.sign().as_ref()[..16].try_into().unwrap()).max(1)
}

pub(crate) fn call_key(key: &hmac::Key, call_id: &str) -> u128 {
    digest(key, &[b"lookup", call_id.as_bytes()])
}

impl Context {
    pub fn from_message(m: &Message) -> Self {
        with_sender(|s| {
            let Ok(f) = m.transaction_fields() else {
                return Self::default();
            };
            let id = f.call_id.as_bytes();
            let from = f.from_tag.unwrap_or_default().as_bytes();
            let to = f.to_tag.unwrap_or_default().as_bytes();
            Self {
                call: call_key(&s.key, f.call_id),
                trace: digest(&s.key, &[b"call", id, from]),
                branch: digest(&s.key, &[b"branch", id, f.via.branch.as_bytes()]) as u64,
                dialog: if to.is_empty() {
                    0
                } else {
                    digest(&s.key, &[b"dialog", id, from.min(to), from.max(to)]) as u64
                },
            }
        })
    }
    pub fn emit(self, name: &'static str, facts: Facts) {
        self.link(name, facts, None)
    }
    pub fn link(self, name: &'static str, facts: Facts, binding: Option<Binding<'_>>) {
        self.record(name, facts, binding, None, None, 0)
    }
    fn record(
        self,
        name: &'static str,
        facts: Facts,
        binding: Option<Binding<'_>>,
        transport: Option<Transport>,
        method: Option<&'static str>,
        status: u16,
    ) {
        if self.trace == 0 {
            return;
        }
        with_sender(|s| {
            let id = s.sequence.fetch_add(1, Relaxed);
            let at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64;
            let binding = binding.map(|b| {
                digest(
                    &s.key,
                    &[
                        b"binding",
                        b.tenant.as_bytes(),
                        &b.device.to_be_bytes(),
                        &b.revision.to_be_bytes(),
                    ],
                )
            });
            QUEUED.fetch_add(1, Relaxed);
            if s.tx
                .try_send(Event {
                    ctx: self,
                    id,
                    name,
                    at,
                    queued: Instant::now(),
                    facts,
                    binding,
                    transport,
                    status,
                    method,
                })
                .is_err()
            {
                LOST.fetch_add(1, Relaxed);
                QUEUED.fetch_sub(1, Relaxed);
            }
        })
    }
}
pub(crate) fn observe(incoming: bool, transport: Transport, m: &Message) {
    let Ok(f) = m.transaction_fields() else {
        return;
    };
    let method = [
        "ACK",
        "BYE",
        "CANCEL",
        "INVITE",
        "OPTIONS",
        "REGISTER",
        "MESSAGE",
        "NOTIFY",
        "REFER",
        "SUBSCRIBE",
        "PRACK",
        "UPDATE",
        "INFO",
        "PUBLISH",
    ]
    .into_iter()
    .find(|v| *v == f.cseq_method);
    let status = match m.start_line() {
        ksip_sip::StartLine::Response { status, .. } => *status,
        _ => 0,
    };
    Context::from_message(m).record(
        if incoming {
            "sip.ingress"
        } else {
            "sip.egress"
        },
        Facts::default(),
        None,
        Some(transport),
        method,
        status,
    );
}

#[derive(Default)]
struct Links(VecDeque<(u128, Instant, u128, u64)>);
impl Links {
    fn span(&mut self, e: &Event) -> Value {
        let mut attrs = vec![attr("ksip.schema", "1"), attr("ksip.observation_id", e.id)];
        let f = e.facts;
        for (key, value) in [
            ("ksip.transaction_id", f.transaction),
            ("ksip.generation", f.generation),
            ("ksip.revision", f.revision),
            ("ksip.wait_id", f.wait),
            ("ksip.operation_id", f.operation),
            ("ksip.io_bytes", f.io_bytes),
            ("ksip.io_outcome", f.io_outcome),
            ("ksip.owner_node", f.owner_node),
            ("ksip.owner_epoch", f.owner_epoch),
            ("ksip.flow_id", f.flow_id),
            ("ksip.branch_id", e.ctx.branch),
            ("ksip.dialog_id", e.ctx.dialog),
            ("sip.status", e.status.into()),
        ] {
            if value != 0 {
                attrs.push(attr(key, value))
            }
        }
        if let Some(t) = e.transport {
            attrs.push(attr(
                "network.transport",
                format!("{t:?}").to_ascii_lowercase(),
            ))
        }
        if let Some(method) = e.method {
            attrs.push(attr("sip.method", method))
        }
        let mut links = Vec::new();
        while self
            .0
            .front()
            .is_some_and(|(_, at, _, _)| at.elapsed() > Duration::from_secs(300))
        {
            self.0.pop_front();
        }
        if let Some(key) = e.binding {
            if e.name == "ksip.registrar.commit" {
                if self.0.len() == 4096 {
                    self.0.pop_front();
                }
                self.0.push_back((key, e.queued, e.ctx.trace, e.id));
            } else if let Some((_, _, trace, id)) =
                self.0.iter().rev().find(|(k, _, _, _)| *k == key)
            {
                links
                    .push(json!({"traceId":format!("{trace:032x}"),"spanId":format!("{id:016x}")}));
            }
        }
        json!({"name":e.name,"traceId":format!("{:032x}",e.ctx.trace),"spanId":format!("{:016x}",e.id),"kind":1,
 "startTimeUnixNano":e.at.saturating_sub(f.elapsed.as_nanos().min(u64::MAX as u128) as u64).to_string(),"endTimeUnixNano":e.at.to_string(),
 "attributes":attrs,"links":links})
    }
}
fn attr(name: &str, value: impl ToString) -> Value {
    json!({"key":name,"value":{"stringValue":value.to_string()}})
}

// The qualified collector returns a fixed-length JSON document and closes the
// connection. A 200 can still report partial rejection. Never retry a batch.
fn accepted(reply: &[u8], count: u64) -> Option<u64> {
    let text = std::str::from_utf8(reply).ok()?;
    let (head, body) = text.split_once("\r\n\r\n")?;
    let mut lines = head.lines();
    let mut status = lines.next()?.split_whitespace();
    if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) || status.next()? != "200" {
        return None;
    }
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return None;
            }
            length = Some(value.trim().parse::<usize>().ok()?);
        }
    }
    if length.is_some_and(|n| n != body.len()) {
        return None;
    }
    let result: Value = serde_json::from_str(body).ok()?;
    let Some(partial) = result.as_object()?.get("partialSuccess") else {
        return Some(count);
    };
    let Some(n) = partial.as_object()?.get("rejectedSpans") else {
        return Some(count);
    };
    count.checked_sub(n.as_u64().or_else(|| n.as_str()?.parse().ok())?)
}

fn send(config: &Otel, spans: Vec<Value>) -> std::io::Result<u64> {
    let n = spans.len() as u64;
    let body=json!({"resourceSpans":[{"resource":{"attributes":[attr("service.name","ksip"),attr("service.instance.id",&config.node_id)]},"scopeSpans":[{"scope":{"name":"ksip.native","version":"1"},"spans":spans}]}]}).to_string();
    let timeout = Duration::from_millis(200);
    let mut conn = crate::export::Timed::connect(&config.destination, timeout)?;
    let headers = format!(
        "POST /v1/traces HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        config.destination,
        body.len()
    );
    conn.write_all(headers.as_bytes())?;
    conn.write_all(body.as_bytes())?;
    let mut reply = Vec::new();
    conn.take(16385).read_to_end(&mut reply)?;
    if reply.len() > 16384 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    accepted(&reply, n).ok_or_else(|| std::io::ErrorKind::InvalidData.into())
}
pub(crate) struct Worker {
    sender: Option<Sender>,
    join: JoinHandle<()>,
    alive: Arc<AtomicBool>,
}
impl Worker {
    pub fn stage(config: Otel, key: Arc<hmac::Key>) -> std::io::Result<Self> {
        // Shared trace keys must not synchronize span sequences across processes.
        let mut seed = [0; 8];
        SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| std::io::Error::other("span seed unavailable"))?;
        let sequence = AtomicU64::new(u64::from_be_bytes(seed).max(1));
        let (tx, rx) = mpsc::sync_channel::<Event>(config.capacity);
        let alive = Arc::new(AtomicBool::new(true));
        let valid = alive.clone();
        let join = thread::Builder::new()
            .name("ksip-otlp".into())
            .spawn(move || {
                let mut links = Links::default();
                while let Ok(first) = rx.recv() {
                    let mut batch = Vec::new();
                    for e in std::iter::once(first).chain(rx.try_iter().take(31)) {
                        QUEUED.fetch_sub(1, Relaxed);
                        if !valid.load(Acquire) || e.queued.elapsed() > Duration::from_secs(3) {
                            LOST.fetch_add(1, Relaxed);
                            continue;
                        }
                        if e.transport.is_some() {
                            crate::operator::insert(e.ctx.call, e.ctx.trace, e.at, e.queued);
                        }
                        batch.push(links.span(&e))
                    }
                    let n = batch.len() as u64;
                    if n == 0 {
                        continue;
                    }
                    let sent = if valid.load(Acquire) {
                        send(&config, batch).unwrap_or(0)
                    } else {
                        0
                    };
                    SENT.fetch_add(sent, Relaxed);
                    if sent < n {
                        LOST.fetch_add(n - sent, Relaxed);
                        thread::sleep(Duration::from_millis(40))
                    }
                }
            })?;
        Ok(Self {
            sender: Some(Sender { tx, key, sequence }),
            join,
            alive,
        })
    }
}

#[cfg(test)]
#[test]
fn bounded_collector_responses() {
    let response = |body: &str| accepted(format!("HTTP/1.1 200 OK\r\n\r\n{body}").as_bytes(), 3);
    assert_eq!(response("{}"), Some(3));
    assert_eq!(
        response(r#"{"partialSuccess":{"rejectedSpans":"1"}}"#),
        Some(2)
    );
    assert_eq!(
        response(r#"{"partialSuccess":{"rejectedSpans":3}}"#),
        Some(0)
    );
    assert_eq!(response(r#"{"partialSuccess":{"rejectedSpans":4}}"#), None);
    assert_eq!(response(r#"{"partialSuccess":false}"#), None);
    assert_eq!(
        accepted(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n{}", 3),
        None
    );
    assert_eq!(accepted(b"HTTP/1.1 503 Down\r\n\r\n{}", 3), None);
    assert_eq!(accepted(b"HTTP/1.1 200", 3), None);
}
pub(crate) fn publish(mut next: Option<Worker>, current: &mut Option<Worker>) {
    let mut tx = ACTIVE.write().unwrap_or_else(|p| p.into_inner());
    if let Some(old) = current.as_ref() {
        old.alive.store(false, Release)
    }
    *tx = next.as_mut().and_then(|w| w.sender.take());
    ENABLED.store(tx.is_some(), Release);
    drop(tx);
    if let Some(old) = std::mem::replace(current, next) {
        let _ = old.join.join();
        crate::operator::clear();
    }
}
