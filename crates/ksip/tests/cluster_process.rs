//! Two-process, loopback-only cluster lab. The static keys and operator control
//! channel are synthetic test fixtures, not a production authentication scheme.
use ksip::cluster::{
    Applied, Cluster, Contact, Error, Limits, Owner, Registration, RegistrationEvent, Scope,
    Transaction,
};
use ring::hmac;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env,
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    num::NonZeroU64,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
#[path = "../../../lab/cluster/durable.rs"]
mod durable;

const MAX_FRAME: usize = 4096;
const LAB_KEYS: [[u8; 32]; 2] = [[0x11; 32], [0x22; 32]];
fn owner(node: u64, epoch: u64) -> Owner {
    Owner {
        node: NonZeroU64::new(node).unwrap(),
        epoch: NonZeroU64::new(epoch).unwrap(),
    }
}
fn scope() -> Scope {
    Scope::new("lab-tenant", "sip:alice@lab.invalid").unwrap()
}
fn registration(revision: u64, flow: u64) -> Registration {
    Registration {
        scope: scope(),
        revision,
        contacts: vec![Contact {
            uri: "sip:device@client.invalid;transport=ws".into(),
            flow_id: NonZeroU64::new(flow).unwrap(),
            expires_at: 2000,
        }],
    }
}
fn tombstone(revision: u64) -> Registration {
    Registration {
        scope: scope(),
        revision,
        contacts: Vec::new(),
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Payload {
    Snapshot {
        epoch: u64,
        watermark: u64,
        revision: Option<u64>,
        flow: Option<u64>,
    },
    Event {
        epoch: u64,
        sequence: u64,
        revision: u64,
        flow: Option<u64>,
    },
    Check {
        epoch: u64,
        revision: u64,
        flow: u64,
        request: u64,
    },
    Checked {
        request: u64,
        epoch: u64,
        allowed: bool,
    },
}
fn seal(sender: u8, payload: &Payload) -> Vec<u8> {
    let body = serde_json::to_vec(payload).unwrap();
    assert!(body.len() < MAX_FRAME - 33);
    let mut data = vec![sender];
    data.extend_from_slice(&body);
    let tag = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, &LAB_KEYS[usize::from(sender - 1)]),
        &data,
    );
    data.extend_from_slice(tag.as_ref());
    data
}
fn open(data: &[u8]) -> Result<(u8, Payload), &'static str> {
    if data.len() < 34 || data.len() > MAX_FRAME || !(1..=2).contains(&data[0]) {
        return Err("AUTH");
    }
    let (signed, mac) = data.split_at(data.len() - 32);
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, &LAB_KEYS[usize::from(data[0] - 1)]),
        signed,
        mac,
    )
    .map_err(|_| "AUTH")?;
    let payload = serde_json::from_slice(&signed[1..]).map_err(|_| "INVALID")?;
    Ok((data[0], payload))
}
fn send(addr: SocketAddr, frame: &[u8]) -> std::io::Result<()> {
    if addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) || addr.port() == 0 || frame.len() > MAX_FRAME {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let mut socket = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    socket.write_all(&(frame.len() as u32).to_be_bytes())?;
    socket.write_all(frame)
}
fn recv_frame(mut stream: TcpStream) -> Option<Vec<u8>> {
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let mut length = [0; 4];
    stream.read_exact(&mut length).ok()?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_FRAME || length == 0 {
        return None;
    }
    let mut frame = vec![0; length];
    stream.read_exact(&mut frame).ok()?;
    Some(frame)
}
fn control_line(reader: &mut BufReader<TcpStream>) -> std::io::Result<Option<String>> {
    let mut bytes = Vec::new();
    let count = reader.take(1025).read_until(b'\n', &mut bytes)?;
    if count == 0 {
        return Ok(None);
    }
    if count > 1024 || bytes.last() != Some(&b'\n') {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| std::io::ErrorKind::InvalidData.into())
}

struct Node {
    id: u8,
    epoch: u64,
    peer: Option<SocketAddr>,
    cluster: Cluster,
    events: BTreeMap<u64, RegistrationEvent>,
    latest: Option<Registration>,
    watermark: u64,
    peer_epoch: u64,
    peer_watermark: u64,
    live: bool,
    pending_check: Option<(u64, u64, u64, u64)>,
    pending_durable_check: Option<(u64, u64, u64, u64)>,
    last_check: u64,
    durable: Option<durable::Durable>,
    registrar: ksip_registrar::Registrar,
}
impl Node {
    fn new(id: u8, epoch: u64) -> Self {
        let own = owner(u64::from(id), epoch);
        let mut cluster = Cluster::new(own, Limits::default()).unwrap();
        cluster
            .authorize_epoch(owner(u64::from(3 - id), 1))
            .unwrap();
        cluster.reconcile(own, 0, vec![]).unwrap();
        Self {
            id,
            epoch,
            peer: None,
            cluster,
            events: BTreeMap::new(),
            latest: None,
            watermark: 0,
            peer_epoch: 1,
            peer_watermark: 0,
            live: false,
            pending_check: None,
            pending_durable_check: None,
            last_check: 0,
            durable: None,
            registrar: ksip_registrar::Registrar::new(
                ksip_registrar::Limits::default(),
                &["sip:alice@lab.invalid"],
            )
            .unwrap(),
        }
    }
    fn send(&self, payload: &Payload, corrupt: bool) -> String {
        let mut frame = seal(self.id, payload);
        if corrupt {
            let end = frame.len() - 1;
            frame[end] ^= 1;
        }
        match self.peer.and_then(|peer| send(peer, &frame).ok()) {
            Some(()) => "SENT".into(),
            None => "SEND_ERROR".into(),
        }
    }
    fn receive(&mut self, frame: Vec<u8>) -> String {
        let (sender, payload) = match open(&frame) {
            Ok(value) => value,
            Err(error) => return error.into(),
        };
        if sender != 3 - self.id {
            return "FOREIGN".into();
        }
        match payload {
            Payload::Snapshot {
                epoch,
                watermark,
                revision,
                flow,
            } => {
                let entries = match (revision, flow) {
                    (None, None) => vec![],
                    (Some(revision), Some(flow)) if revision > 0 && flow > 0 => {
                        vec![registration(revision, flow)]
                    }
                    (Some(revision), None) if revision > 0 => vec![tombstone(revision)],
                    _ => return "INVALID".into(),
                };
                if epoch == 0 {
                    return "INVALID".into();
                }
                match self
                    .cluster
                    .reconcile(owner(u64::from(sender), epoch), watermark, entries)
                {
                    Ok(()) => {
                        self.peer_epoch = epoch;
                        self.peer_watermark = watermark;
                        "SNAPSHOT_OK".into()
                    }
                    Err(e) => format!("SNAPSHOT_{e:?}"),
                }
            }
            Payload::Event {
                epoch,
                sequence,
                revision,
                flow,
            } => {
                if epoch == 0 || revision == 0 || flow == Some(0) {
                    return "INVALID".into();
                }
                let event = RegistrationEvent {
                    owner: owner(u64::from(sender), epoch),
                    sequence,
                    registration: flow
                        .map_or_else(|| tombstone(revision), |flow| registration(revision, flow)),
                };
                match self.cluster.apply(event) {
                    Ok(Applied::Applied) => {
                        self.peer_epoch = epoch;
                        self.peer_watermark = sequence;
                        "EVENT_APPLIED".into()
                    }
                    Ok(Applied::Duplicate) => "EVENT_DUPLICATE".into(),
                    Err(e) => format!("EVENT_{e:?}"),
                }
            }
            Payload::Check {
                epoch,
                revision,
                flow,
                request,
            } => {
                let allowed = self.id == 1
                    && epoch == self.epoch
                    && self.live
                    && self
                        .cluster
                        .contacts(owner(1, self.epoch), &scope(), 1000)
                        .ok()
                        .is_some_and(|entries| {
                            entries.iter().any(|entry| {
                                entry.revision == revision && entry.contact.flow_id.get() == flow
                            })
                        });
                if self.send(
                    &Payload::Checked {
                        request,
                        epoch: self.epoch,
                        allowed,
                    },
                    false,
                ) != "SENT"
                {
                    return "CHECK_SEND_ERROR".into();
                }
                "CHECK_PROCESSED".into()
            }
            Payload::Checked {
                request,
                epoch,
                allowed,
            } => {
                if let Some((expected, expected_epoch, revision, flow)) = self.pending_durable_check
                {
                    if request != expected {
                        return "CHECK_UNMATCHED".into();
                    }
                    self.pending_durable_check = None;
                    let current = self
                        .durable
                        .as_mut()
                        .and_then(|d| d.contact(expected_epoch));
                    if epoch != expected_epoch
                        || current.is_none_or(|c| {
                            c.revision != revision || c.contact.flow_id.get() != flow
                        })
                    {
                        return "CHECK_STALE".into();
                    }
                    if !allowed && let Some(durable) = &mut self.durable {
                        durable.owner_unreachable(expected_epoch);
                    }
                    return if allowed {
                        "CHECK_ALLOWED".into()
                    } else {
                        "CHECK_DENIED".into()
                    };
                }
                let Some((expected_request, expected_epoch, revision, flow)) = self.pending_check
                else {
                    return "CHECK_UNMATCHED".into();
                };
                if self.id != 2 || expected_request != request {
                    return "CHECK_UNMATCHED".into();
                }
                self.pending_check = None;
                if epoch != expected_epoch
                    || self
                        .cluster
                        .contacts(owner(1, expected_epoch), &scope(), 1000)
                        .ok()
                        .is_none_or(|entries| {
                            !entries.iter().any(|entry| {
                                entry.revision == revision && entry.contact.flow_id.get() == flow
                            })
                        })
                {
                    return "CHECK_STALE".into();
                }
                if allowed {
                    "CHECK_ALLOWED".into()
                } else {
                    "CHECK_DENIED".into()
                }
            }
        }
    }
    fn command(&mut self, line: &str, frames: &mpsc::Receiver<Vec<u8>>) -> String {
        let p: Vec<_> = line.split_ascii_whitespace().collect();
        match p.as_slice() {
            ["DURABLE_INIT", path, epoch] if self.id == 2 => {
                let Ok(epoch) = epoch.parse::<u64>() else {
                    return "INVALID".into();
                };
                match durable::Durable::new(self.epoch, epoch, std::path::PathBuf::from(path)) {
                    Ok((durable, state)) => {
                        self.durable = Some(durable);
                        state.into()
                    }
                    Err(_) => "STORAGE_INVALID".into(),
                }
            }
            ["DURABLE_FAIL"] => match &self.durable {
                Some(d) => {
                    d.fail_next();
                    "OK".into()
                }
                None => "INVALID".into(),
            },
            ["DURABLE_REOPEN"] => match &mut self.durable {
                Some(d) => {
                    if d.reopen().is_ok() {
                        "OK".into()
                    } else {
                        "INVALID".into()
                    }
                }
                None => "INVALID".into(),
            },
            ["DURABLE_WRITES"] => self
                .durable
                .as_ref()
                .map_or_else(|| "INVALID".into(), |d| format!("{}", d.writes())),
            ["DURABLE_FENCE", epoch] => match (self.durable.as_mut(), epoch.parse::<u64>()) {
                (Some(d), Ok(epoch)) => d.fence(epoch),
                _ => "INVALID".into(),
            },
            ["DURABLE_LOOKUP", epoch] => match (self.durable.as_mut(), epoch.parse::<u64>()) {
                (Some(d), Ok(epoch)) => d.lookup(epoch),
                _ => "INVALID".into(),
            },
            ["DURABLE_PUMP"] => match (
                self.durable.as_mut(),
                frames.recv_timeout(Duration::from_secs(3)),
            ) {
                (Some(d), Ok(frame)) => d.receive(frame),
                _ => "NO_FRAME".into(),
            },
            ["DURABLE_CHECK", epoch, request] => {
                let (Ok(epoch), Ok(request)) = (epoch.parse::<u64>(), request.parse::<u64>())
                else {
                    return "INVALID".into();
                };
                if request <= self.last_check
                    || self.pending_check.is_some()
                    || self.pending_durable_check.is_some()
                {
                    return "INVALID".into();
                }
                let Some(contact) = self.durable.as_mut().and_then(|d| d.contact(epoch)) else {
                    return "NO_CONTACT".into();
                };
                let payload = Payload::Check {
                    epoch,
                    revision: contact.revision,
                    flow: contact.contact.flow_id.get(),
                    request,
                };
                let result = self.send(&payload, false);
                if result == "SENT" {
                    self.pending_durable_check = Some((
                        request,
                        epoch,
                        contact.revision,
                        contact.contact.flow_id.get(),
                    ));
                    self.last_check = request;
                } else if let Some(durable) = &mut self.durable {
                    durable.owner_unreachable(epoch);
                }
                result
            }
            ["PEER", addr] => {
                self.peer = addr.parse().ok();
                if self.peer.is_some() { "OK" } else { "INVALID" }.into()
            }
            ["REAL_UPDATE", seq, rev, flow] if self.id == 1 => {
                let (Ok(sequence), Ok(revision), Ok(flow)) =
                    (seq.parse::<u64>(), rev.parse::<u32>(), flow.parse::<u64>())
                else {
                    return "INVALID".into();
                };
                let Some(flow_id) = NonZeroU64::new(flow) else {
                    return "INVALID".into();
                };
                if sequence == 0 || revision == 0 || self.events.len() >= 16 {
                    return "INVALID".into();
                }
                let uri = "sip:device@client.invalid;transport=ws";
                let mut registrar = self.registrar.clone();
                let mut metadata = BTreeMap::new();
                metadata.insert(
                    uri.to_owned(),
                    ksip_registrar::ContactMetadata {
                        flow_id: Some(flow_id),
                        ..Default::default()
                    },
                );
                let request = ksip_registrar::Registration {
                    aor: "sip:alice@lab.invalid".into(),
                    call_id: "synthetic-cluster".into(),
                    cseq: revision,
                    updates: ksip_registrar::Changes::Contacts(vec![
                        ksip_registrar::ContactUpdate {
                            uri: uri.into(),
                            expires: 1000,
                            q: 1000,
                            flow: Some(flow.to_string()),
                        },
                    ]),
                };
                if registrar
                    .register_with_metadata(
                        sequence,
                        "sip:alice@lab.invalid",
                        request,
                        metadata,
                        |_| Ok::<_, ()>(()),
                    )
                    .is_err()
                {
                    return "REGISTRAR_ERROR".into();
                }
                let Ok(snapshot) = registrar.snapshot(sequence, "sip:alice@lab.invalid", None)
                else {
                    return "REGISTRAR_ERROR".into();
                };
                let contacts = snapshot
                    .bindings
                    .into_iter()
                    .map(|binding| Contact {
                        uri: binding.binding.uri,
                        flow_id: binding.metadata.flow_id.expect("native flow"),
                        expires_at: 1000 + binding.binding.expires_at - sequence,
                    })
                    .collect();
                let reg = Registration {
                    scope: scope(),
                    revision: snapshot.revision,
                    contacts,
                };
                let event = RegistrationEvent {
                    owner: owner(u64::from(self.id), self.epoch),
                    sequence,
                    registration: reg.clone(),
                };
                match self.cluster.apply(event.clone()) {
                    Ok(Applied::Applied) => {
                        self.registrar = registrar;
                        self.watermark = sequence;
                        self.latest = Some(reg);
                        self.events.insert(sequence, event);
                        self.live = true;
                        "UPDATED".into()
                    }
                    other => format!("UPDATE_{other:?}"),
                }
            }
            ["UPDATE", seq, rev, flow] => {
                let (Ok(sequence), Ok(revision), Ok(flow)) =
                    (seq.parse::<u64>(), rev.parse::<u64>(), flow.parse::<u64>())
                else {
                    return "INVALID".into();
                };
                if revision == 0 || flow == 0 || self.events.len() >= 16 {
                    return "INVALID".into();
                }
                let reg = registration(revision, flow);
                let event = RegistrationEvent {
                    owner: owner(u64::from(self.id), self.epoch),
                    sequence,
                    registration: reg.clone(),
                };
                match self.cluster.apply(event.clone()) {
                    Ok(Applied::Applied) => {
                        self.watermark = sequence;
                        self.latest = Some(reg);
                        self.events.insert(sequence, event);
                        self.live = true;
                        "UPDATED".into()
                    }
                    other => format!("UPDATE_{other:?}"),
                }
            }
            ["REMOVE", seq, rev] => {
                let (Ok(sequence), Ok(revision)) = (seq.parse::<u64>(), rev.parse::<u64>()) else {
                    return "INVALID".into();
                };
                if revision == 0 || self.events.len() >= 16 {
                    return "INVALID".into();
                }
                let reg = tombstone(revision);
                let event = RegistrationEvent {
                    owner: owner(u64::from(self.id), self.epoch),
                    sequence,
                    registration: reg.clone(),
                };
                match self.cluster.apply(event.clone()) {
                    Ok(Applied::Applied) => {
                        self.watermark = sequence;
                        self.latest = Some(reg);
                        self.events.insert(sequence, event);
                        self.live = false;
                        "REMOVED".into()
                    }
                    other => format!("REMOVE_{other:?}"),
                }
            }
            ["SNAPSHOT"] => self.send(
                &Payload::Snapshot {
                    epoch: self.epoch,
                    watermark: self.watermark,
                    revision: self.latest.as_ref().map(|r| r.revision),
                    flow: self
                        .latest
                        .as_ref()
                        .and_then(|r| r.contacts.first())
                        .map(|c| c.flow_id.get()),
                },
                false,
            ),
            ["EVENT", sequence] | ["CORRUPT", sequence] => {
                let Ok(sequence) = sequence.parse::<u64>() else {
                    return "INVALID".into();
                };
                let Some(event) = self.events.get(&sequence) else {
                    return "INVALID".into();
                };
                self.send(
                    &Payload::Event {
                        epoch: self.epoch,
                        sequence,
                        revision: event.registration.revision,
                        flow: event.registration.contacts.first().map(|c| c.flow_id.get()),
                    },
                    p[0] == "CORRUPT",
                )
            }
            ["PUMP"] => match frames.recv_timeout(Duration::from_secs(3)) {
                Ok(frame) => self.receive(frame),
                Err(_) => "NO_FRAME".into(),
            },
            ["LOST", epoch, through] => match (epoch.parse::<u64>(), through.parse::<u64>()) {
                (Ok(epoch), Ok(through)) if epoch > 0 => {
                    match self.cluster.mark_lost(owner(1, epoch), through) {
                        Ok(()) => "LOST".into(),
                        Err(e) => format!("LOST_{e:?}"),
                    }
                }
                _ => "INVALID".into(),
            },
            ["FENCE", epoch] => match epoch.parse::<u64>() {
                Ok(epoch) if epoch > 0 => match self.cluster.authorize_epoch(owner(1, epoch)) {
                    Ok(()) => {
                        if self.peer_epoch != epoch {
                            self.peer_epoch = epoch;
                            self.peer_watermark = 0;
                        }
                        "FENCED".into()
                    }
                    Err(e) => format!("FENCE_{e:?}"),
                },
                _ => "INVALID".into(),
            },
            ["LOOKUP", epoch] => match epoch.parse::<u64>() {
                Ok(epoch) if epoch > 0 => {
                    match self.cluster.contacts(owner(1, epoch), &scope(), 1000) {
                        Ok(v) if v.is_empty() => "EMPTY".into(),
                        Ok(v) => format!(
                            "CONTACT {} {} {}",
                            v[0].owner.node, v[0].revision, v[0].contact.flow_id
                        ),
                        Err(e) => format!("LOOKUP_{e:?}"),
                    }
                }
                _ => "INVALID".into(),
            },
            ["CHECK", epoch, request] => {
                let (Ok(epoch), Ok(request)) = (epoch.parse::<u64>(), request.parse::<u64>())
                else {
                    return "INVALID".into();
                };
                if self.id != 2
                    || epoch == 0
                    || request <= self.last_check
                    || self.pending_check.is_some()
                {
                    return "INVALID".into();
                }
                let Ok(contacts) = self.cluster.contacts(owner(1, epoch), &scope(), 1000) else {
                    return "NO_CONTACT".into();
                };
                let Some(contact) = contacts.first() else {
                    return "NO_CONTACT".into();
                };
                let payload = Payload::Check {
                    epoch,
                    revision: contact.revision,
                    flow: contact.contact.flow_id.get(),
                    request,
                };
                let result = self.send(&payload, false);
                if result == "SENT" {
                    self.pending_check = Some((
                        request,
                        epoch,
                        contact.revision,
                        contact.contact.flow_id.get(),
                    ));
                    self.last_check = request;
                } else if self.peer_epoch == epoch {
                    let _ = self.cluster.mark_lost(owner(1, epoch), self.peer_watermark);
                }
                result
            }
            ["LOCAL_CHECK", epoch] => match epoch.parse::<u64>() {
                Ok(epoch) if epoch > 0 => {
                    let Ok(entries) = self.cluster.contacts(owner(1, epoch), &scope(), 1000) else {
                        return "NO_CONTACT".into();
                    };
                    let Some(contact) = entries.first() else {
                        return "NO_CONTACT".into();
                    };
                    let handle = Transaction {
                        owner: contact.owner,
                        tenant: "lab-tenant".into(),
                        id: NonZeroU64::new(55).unwrap(),
                        generation: NonZeroU64::new(1).unwrap(),
                    };
                    if self
                        .cluster
                        .observe_transaction(handle.clone(), 1, 5000)
                        .is_err()
                    {
                        return "NO_CONTACT".into();
                    }
                    if self.cluster.commit_local(&handle, 0, 1) == Err(Error::NotLocal) {
                        "OWNER_ONLY".into()
                    } else {
                        "INVALID".into()
                    }
                }
                _ => "INVALID".into(),
            },
            ["DROP_FLOW"] => {
                self.live = false;
                "DROPPED".into()
            }
            ["QUIT"] => "BYE".into(),
            _ => "INVALID".into(),
        }
    }
}

#[test]
fn node_process() {
    let Ok(id) = env::var("KSIP_CLUSTER_LAB_NODE") else {
        return;
    };
    let id: u8 = id.parse().unwrap();
    assert!((1..=2).contains(&id));
    let epoch: u64 = env::var("KSIP_CLUSTER_LAB_EPOCH").unwrap().parse().unwrap();
    let control_addr: SocketAddr = env::var("KSIP_CLUSTER_LAB_CONTROL")
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(control_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let local = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let (sender, frames) = mpsc::sync_channel(16);
    let running = Arc::new(AtomicBool::new(true));
    let worker_running = Arc::clone(&running);
    let worker = thread::spawn(move || {
        while worker_running.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, peer)) if peer.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) => {
                    if let Some(frame) = recv_frame(stream) {
                        let _ = sender.try_send(frame);
                    }
                }
                Ok(_) => (),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(_) => break,
            }
        }
    });
    let mut control = TcpStream::connect_timeout(&control_addr, Duration::from_secs(3)).unwrap();
    control
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    control
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    writeln!(control, "HELLO {id} {local}").unwrap();
    let mut reader = BufReader::new(control.try_clone().unwrap());
    let mut node = Node::new(id, epoch);
    while let Ok(Some(line)) = control_line(&mut reader) {
        let response = node.command(&line, &frames);
        writeln!(control, "{response}").unwrap();
        if response == "BYE" {
            break;
        }
    }
    running.store(false, Ordering::Release);
    worker.join().unwrap();
}

struct Process {
    child: Child,
    control: TcpStream,
    reader: BufReader<TcpStream>,
    address: SocketAddr,
}
impl Process {
    fn command(&mut self, command: &str) -> String {
        writeln!(self.control, "{command}").unwrap();
        let reply = control_line(&mut self.reader)
            .unwrap()
            .expect("lab node closed control connection");
        reply.trim().to_owned()
    }
    fn quit(&mut self) {
        assert_eq!(self.command("QUIT"), "BYE");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < deadline, "lab node did not exit");
            thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
fn spawn_node(listener: &TcpListener, id: u8, epoch: u64) -> Process {
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", "node_process", "--nocapture"])
        .env("KSIP_CLUSTER_LAB_NODE", id.to_string())
        .env("KSIP_CLUSTER_LAB_EPOCH", epoch.to_string())
        .env(
            "KSIP_CLUSTER_LAB_CONTROL",
            listener.local_addr().unwrap().to_string(),
        )
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let control = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if child.try_wait().unwrap().is_some() || Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("cluster lab node failed to start");
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("lab control listener: {e}"),
        }
    };
    control
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    control
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new(control.try_clone().unwrap());
    let hello = control_line(&mut reader)
        .unwrap()
        .expect("missing lab hello");
    let words: Vec<_> = hello.split_ascii_whitespace().collect();
    assert_eq!(words.len(), 3);
    assert_eq!(words[0], "HELLO");
    assert_eq!(words[1], id.to_string());
    let address: SocketAddr = words[2].parse().unwrap();
    assert_eq!(address.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    Process {
        child,
        control,
        reader,
        address,
    }
}

#[test]
fn authenticated_two_process_reconciliation_and_epoch_restart() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut a = spawn_node(&listener, 1, 1);
    let mut b = spawn_node(&listener, 2, 1);
    assert_ne!(a.child.id(), b.child.id());
    assert_ne!(a.child.id(), std::process::id());
    assert_ne!(b.child.id(), std::process::id());
    assert_eq!(a.command(&format!("PEER {}", b.address)), "OK");
    assert_eq!(b.command(&format!("PEER {}", a.address)), "OK");
    assert_eq!(a.command("SNAPSHOT"), "SENT");
    assert_eq!(b.command("PUMP"), "SNAPSHOT_OK");
    assert_eq!(a.command("UPDATE 1 1 101"), "UPDATED");
    assert_eq!(a.command("EVENT 1"), "SENT");
    assert_eq!(b.command("PUMP"), "EVENT_APPLIED");
    assert_eq!(a.command("EVENT 1"), "SENT");
    assert_eq!(b.command("PUMP"), "EVENT_DUPLICATE");
    assert_eq!(a.command("CORRUPT 1"), "SENT");
    assert_eq!(b.command("PUMP"), "AUTH");
    let wrong_sender = seal(
        2,
        &Payload::Event {
            epoch: 1,
            sequence: 2,
            revision: 2,
            flow: Some(102),
        },
    );
    send(b.address, &wrong_sender).unwrap();
    assert_eq!(b.command("PUMP"), "FOREIGN");
    assert_eq!(b.command("LOOKUP 1"), "CONTACT 1 1 101");
    assert_eq!(b.command("LOCAL_CHECK 1"), "OWNER_ONLY");
    let refused = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let refused_address = refused.local_addr().unwrap();
    drop(refused);
    assert_eq!(b.command(&format!("PEER {refused_address}")), "OK");
    assert_eq!(b.command("CHECK 1 9"), "SEND_ERROR");
    assert_eq!(b.command("LOOKUP 1"), "LOOKUP_NeedsReconciliation");
    assert_eq!(b.command(&format!("PEER {}", a.address)), "OK");
    assert_eq!(a.command("SNAPSHOT"), "SENT");
    assert_eq!(b.command("PUMP"), "SNAPSHOT_OK");
    assert_eq!(b.command("CHECK 1 10"), "SENT");
    assert_eq!(a.command("PUMP"), "CHECK_PROCESSED");
    assert_eq!(b.command("PUMP"), "CHECK_ALLOWED");
    let repeated_check = seal(
        1,
        &Payload::Checked {
            request: 10,
            epoch: 1,
            allowed: true,
        },
    );
    send(b.address, &repeated_check).unwrap();
    assert_eq!(b.command("PUMP"), "CHECK_UNMATCHED");
    assert_eq!(b.command("CHECK 1 10"), "INVALID");
    assert_eq!(a.command("DROP_FLOW"), "DROPPED");
    assert_eq!(b.command("CHECK 1 11"), "SENT");
    assert_eq!(a.command("PUMP"), "CHECK_PROCESSED");
    assert_eq!(b.command("PUMP"), "CHECK_DENIED");
    assert_eq!(a.command("UPDATE 2 2 102"), "UPDATED");
    assert_eq!(a.command("UPDATE 3 3 103"), "UPDATED");
    assert_eq!(a.command("EVENT 3"), "SENT");
    assert_eq!(b.command("PUMP"), "EVENT_NeedsReconciliation");
    assert_eq!(b.command("LOOKUP 1"), "LOOKUP_NeedsReconciliation");
    assert_eq!(b.command("LOST 1 3"), "LOST");
    assert_eq!(a.command("EVENT 2"), "SENT");
    assert_eq!(b.command("PUMP"), "EVENT_NeedsReconciliation");
    let stale_snapshot = seal(
        1,
        &Payload::Snapshot {
            epoch: 1,
            watermark: 2,
            revision: Some(2),
            flow: Some(102),
        },
    );
    send(b.address, &stale_snapshot).unwrap();
    assert_eq!(b.command("PUMP"), "SNAPSHOT_Stale");
    assert_eq!(a.command("SNAPSHOT"), "SENT");
    assert_eq!(b.command("PUMP"), "SNAPSHOT_OK");
    assert_eq!(b.command("LOOKUP 1"), "CONTACT 1 3 103");
    assert_eq!(a.command("REMOVE 4 4"), "REMOVED");
    assert_eq!(a.command("EVENT 4"), "SENT");
    assert_eq!(b.command("PUMP"), "EVENT_APPLIED");
    assert_eq!(a.command("EVENT 4"), "SENT");
    assert_eq!(b.command("PUMP"), "EVENT_DUPLICATE");
    assert_eq!(a.command("EVENT 3"), "SENT");
    assert_eq!(b.command("PUMP"), "EVENT_Stale");
    assert_eq!(a.command("SNAPSHOT"), "SENT");
    assert_eq!(b.command("PUMP"), "SNAPSHOT_OK");
    assert_eq!(b.command("LOOKUP 1"), "EMPTY");
    assert_eq!(a.command("UPDATE 5 5 105"), "UPDATED");
    assert_eq!(a.command("EVENT 5"), "SENT");
    assert_eq!(b.command("PUMP"), "EVENT_APPLIED");
    assert_eq!(b.command("LOOKUP 1"), "CONTACT 1 5 105");
    a.quit();
    drop(a);
    let mut a = spawn_node(&listener, 1, 2);
    assert_eq!(a.command(&format!("PEER {}", b.address)), "OK");
    assert_eq!(b.command(&format!("PEER {}", a.address)), "OK");
    assert_eq!(a.command("SNAPSHOT"), "SENT");
    assert_eq!(b.command("PUMP"), "SNAPSHOT_StaleEpoch");
    assert_eq!(b.command("CHECK 1 12"), "SENT");
    assert_eq!(a.command("PUMP"), "CHECK_PROCESSED");
    assert_eq!(b.command("PUMP"), "CHECK_STALE");
    assert_eq!(b.command("CHECK 1 13"), "SENT");
    assert_eq!(b.command("FENCE 2"), "FENCED");
    let delayed_old_check = seal(
        1,
        &Payload::Checked {
            request: 13,
            epoch: 1,
            allowed: true,
        },
    );
    send(b.address, &delayed_old_check).unwrap();
    assert_eq!(b.command("PUMP"), "CHECK_STALE");
    assert_eq!(b.command("LOOKUP 1"), "LOOKUP_StaleEpoch");
    assert_eq!(b.command("LOOKUP 2"), "LOOKUP_NeedsReconciliation");
    assert_eq!(a.command("SNAPSHOT"), "SENT");
    assert_eq!(b.command("PUMP"), "SNAPSHOT_OK");
    assert_eq!(b.command("LOOKUP 2"), "EMPTY");
    assert_eq!(a.command("UPDATE 1 1 201"), "UPDATED");
    assert_eq!(a.command("EVENT 1"), "SENT");
    assert_eq!(b.command("PUMP"), "EVENT_APPLIED");
    let stale_event = seal(
        1,
        &Payload::Event {
            epoch: 1,
            sequence: 6,
            revision: 6,
            flow: Some(106),
        },
    );
    send(b.address, &stale_event).unwrap();
    assert_eq!(b.command("PUMP"), "EVENT_StaleEpoch");
    assert_eq!(b.command("LOOKUP 2"), "CONTACT 1 1 201");
    a.quit();
    b.quit();
}

#[test]
fn durable_two_process_registrar_reconciliation_fails_closed_on_storage_loss() {
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let path = std::env::temp_dir().join(format!("ksip-cluster-durable-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let scratch = Scratch(path);
    let init = |epoch| format!("DURABLE_INIT {} {epoch}", scratch.0.display());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut a = spawn_node(&listener, 1, 1);
    let mut b = spawn_node(&listener, 2, 1);
    assert_ne!(a.child.id(), b.child.id());
    assert_eq!(a.command(&format!("PEER {}", b.address)), "OK");
    assert_eq!(b.command(&format!("PEER {}", a.address)), "OK");
    assert_eq!(b.command(&init(1)), "DURABLE_EMPTY");
    assert_eq!(b.command("DURABLE_LOOKUP 1"), "LOOKUP_NeedsReconciliation");
    assert_eq!(a.command("SNAPSHOT"), "SENT");
    assert_eq!(b.command("DURABLE_PUMP"), "SNAPSHOT_OK");
    assert_eq!(a.command("REAL_UPDATE 1 1 101"), "UPDATED");
    assert_eq!(a.command("EVENT 1"), "SENT");
    assert_eq!(b.command("DURABLE_PUMP"), "EVENT_APPLIED");
    assert_eq!(b.command("DURABLE_LOOKUP 1"), "CONTACT 1 1 101");
    assert_eq!(b.command("DURABLE_WRITES"), "2");
    assert_eq!(a.command("EVENT 1"), "SENT");
    assert_eq!(b.command("DURABLE_PUMP"), "EVENT_DUPLICATE");
    assert_eq!(b.command("DURABLE_WRITES"), "2");
    assert_eq!(a.command("CORRUPT 1"), "SENT");
    assert_eq!(b.command("DURABLE_PUMP"), "AUTH");
    assert_eq!(b.command("DURABLE_CHECK 1 1"), "SENT");
    assert_eq!(a.command("PUMP"), "CHECK_PROCESSED");
    assert_eq!(b.command("PUMP"), "CHECK_ALLOWED");
    assert_eq!(a.command("DROP_FLOW"), "DROPPED");
    assert_eq!(b.command("DURABLE_CHECK 1 2"), "SENT");
    assert_eq!(a.command("PUMP"), "CHECK_PROCESSED");
    assert_eq!(b.command("PUMP"), "CHECK_DENIED");
    assert_eq!(b.command("DURABLE_LOOKUP 1"), "LOOKUP_NeedsReconciliation");
    assert_eq!(a.command("REAL_UPDATE 2 2 102"), "UPDATED");
    assert_eq!(a.command("SNAPSHOT"), "SENT");
    assert_eq!(b.command("DURABLE_PUMP"), "SNAPSHOT_OK");
    assert_eq!(b.command("DURABLE_FAIL"), "OK");
    assert_eq!(a.command("REAL_UPDATE 3 3 103"), "UPDATED");
    assert_eq!(a.command("EVENT 3"), "SENT");
    assert_eq!(b.command("DURABLE_PUMP"), "STORAGE_FAILED");
    assert_eq!(b.command("DURABLE_LOOKUP 1"), "LOOKUP_NeedsReconciliation");
    assert_eq!(b.command("DURABLE_REOPEN"), "OK");
    assert_eq!(a.command("SNAPSHOT"), "SENT");
    assert_eq!(b.command("DURABLE_PUMP"), "SNAPSHOT_OK");
    let prior_epoch_checkpoint = std::fs::read(scratch.0.join("replica.snapshot")).unwrap();
    b.quit();
    drop(b);
    let mut b = spawn_node(&listener, 2, 2);
    assert_eq!(a.command(&format!("PEER {}", b.address)), "OK");
    assert_eq!(b.command(&format!("PEER {}", a.address)), "OK");
    assert_eq!(b.command(&init(1)), "DURABLE_LOADED_UNTRUSTED");
    assert_eq!(b.command("DURABLE_LOOKUP 1"), "LOOKUP_NeedsReconciliation");
    assert_eq!(a.command("SNAPSHOT"), "SENT");
    assert_eq!(b.command("DURABLE_PUMP"), "SNAPSHOT_OK");
    assert_eq!(b.command("DURABLE_CHECK 1 3"), "SENT");
    assert_eq!(a.command("PUMP"), "CHECK_PROCESSED");
    assert_eq!(b.command("PUMP"), "CHECK_ALLOWED");
    a.quit();
    drop(a);
    let mut a = spawn_node(&listener, 1, 2);
    assert_eq!(a.command(&format!("PEER {}", b.address)), "OK");
    assert_eq!(b.command(&format!("PEER {}", a.address)), "OK");
    assert_eq!(a.command("SNAPSHOT"), "SENT");
    assert_eq!(b.command("DURABLE_PUMP"), "SNAPSHOT_StaleEpoch");
    assert_eq!(b.command("DURABLE_FENCE 2"), "FENCED");
    assert_eq!(b.command("DURABLE_LOOKUP 1"), "LOOKUP_StaleEpoch");
    assert_eq!(b.command("DURABLE_LOOKUP 2"), "LOOKUP_NeedsReconciliation");
    assert_eq!(a.command("SNAPSHOT"), "SENT");
    assert_eq!(b.command("DURABLE_PUMP"), "SNAPSHOT_OK");
    assert_eq!(b.command("DURABLE_LOOKUP 2"), "EMPTY");
    let stale = seal(
        1,
        &Payload::Event {
            epoch: 1,
            sequence: 4,
            revision: 4,
            flow: Some(104),
        },
    );
    send(b.address, &stale).unwrap();
    assert_eq!(b.command("DURABLE_PUMP"), "EVENT_StaleEpoch");
    b.quit();
    drop(b);
    let file = scratch.0.join("replica.snapshot");
    std::fs::write(&file, &prior_epoch_checkpoint).unwrap();
    let mut b = spawn_node(&listener, 2, 3);
    assert_eq!(b.command(&init(2)), "DURABLE_STALE");
    assert_eq!(b.command("DURABLE_LOOKUP 2"), "LOOKUP_NeedsReconciliation");
    b.quit();
    drop(b);
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[0] ^= 1;
    std::fs::write(&file, bytes).unwrap();
    let mut b = spawn_node(&listener, 2, 4);
    assert_eq!(b.command(&init(2)), "STORAGE_INVALID");
    assert_eq!(b.command("DURABLE_LOOKUP 2"), "INVALID");
    b.quit();
    a.quit();
}
