//! Preparation and post-commit publication of mobile push registration effects.
//!
//! A durable journal must atomically reserve an effect ID before any worker
//! submission, and retain unresolved reservations across restart. The journal
//! implementation is supplied by the embedding host; an in-memory journal does
//! not provide restart safety. All journal calls must be bounded and nonblocking.
use super::{
    Authenticator, PushError,
    contact::{self, BindingAction, Wake},
    worker::{CallEvent, CompletionError, Worker},
};
use crate::access::{
    device::DeviceEvent,
    registration::{Publication, PushBinding},
};
use ksip_registrar::CommittedRegistration;
use ksip_sip::{Message, ParseLimits, StartLine};
use sha2::{Digest, Sha256};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Denied,
    Duplicate,
    Journal,
}
/// Does not implement Debug because `binding` contains a push token and the
/// message can still contain an authentication credential.
pub struct Prepared {
    pub message: Message,
    /// Host-computed digest of the original message, for transaction replay identity.
    pub original_digest: [u8; 32],
    pub binding: Option<PushBinding>,
    pub intent: Intent,
    pub wake: Option<Wake>,
}
/// Kept by the native transaction owner until that exact REGISTER commits.
pub struct Intent {
    action: BindingAction,
    device: Option<String>,
}

/// Strip push-only headers and replace the original Contact before storage,
/// guest invocation, upstream forwarding or any response construction. JWT
/// remains in the message solely for the existing authentication path.
pub fn prepare(message: &Message) -> Result<Prepared, Error> {
    let original_digest = Sha256::digest(message.serialize()).into();
    let parsed = contact::parse(message).map_err(|_| Error::Invalid)?;
    let StartLine::Request { method, uri } = message.start_line() else {
        return Err(Error::Invalid);
    };
    let mut bytes = format!("{method} {uri} SIP/2.0\r\n").into_bytes();
    for (name, value) in message.headers() {
        if [
            "x-saylo-push-wake",
            "x-saylo-push-decline",
            "x-saylo-push-revoke",
        ]
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n))
        {
            continue;
        }
        let value = if name.eq_ignore_ascii_case("contact") || name.eq_ignore_ascii_case("m") {
            &parsed.sanitized_contact
        } else {
            value
        };
        bytes.extend_from_slice(name.as_bytes());
        bytes.extend_from_slice(b": ");
        bytes.extend_from_slice(value.as_bytes());
        bytes.extend_from_slice(b"\r\n");
    }
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(message.body());
    let message =
        Message::parse_datagram(&bytes, &ParseLimits::default()).map_err(|_| Error::Invalid)?;
    Ok(Prepared {
        message,
        original_digest,
        binding: parsed.binding,
        intent: Intent {
            action: parsed.action,
            device: parsed.device,
        },
        wake: parsed.wake,
    })
}

/// Reservation, queue and completion states contain no request data or secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Queued,
    /// Gateway accepted the request; this does not confirm device delivery.
    Completed,
    NotQueued,
    Expired,
    Suppressed,
    Unknown,
    JournalFailed,
    /// Gateway queued the event but reported no current target bindings.
    NoTargets,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submitted {
    NoEffect,
    ReservationPending,
}
enum Task {
    Publication(Publication),
    Refresh { aor: String, device: String },
    Call(CallEvent),
}
struct Pending {
    tenant: String,
    task: Task,
    deadline: std::time::Instant,
    reported_expiry: bool,
}
/// Host owner polls durable acknowledgments and worker completions. Neither
/// network nor disk operations execute on the calling thread.
pub struct Owner<A: Authenticator + 'static> {
    worker: Worker<A>,
    journal: super::journal::FileJournal,
    pending: std::collections::HashMap<String, Pending>,
}
impl<A: Authenticator + 'static> Owner<A> {
    pub fn new(worker: Worker<A>, journal: super::journal::FileJournal) -> Self {
        Self {
            worker,
            journal,
            pending: std::collections::HashMap::new(),
        }
    }
    pub fn journal_usage(&self) -> super::journal::Usage {
        self.journal.usage()
    }
    /// Call only for this exact authorized registrar commit, after checking the
    /// native flow and transaction revision. IDs must be globally unique and
    /// stable across restart; unresolved IDs cannot be automatically retried.
    #[allow(clippy::too_many_arguments)]
    pub fn publish(
        &mut self,
        tenant: &str,
        effect_id: &str,
        intent: Intent,
        registration: Option<&CommittedRegistration>,
        device: Option<&DeviceEvent>,
        publication: Option<Publication>,
        timeout: Duration,
    ) -> Result<Submitted, Error> {
        let gateway_aor = registration.map_or("", |r| r.aor.as_str()).to_owned();
        self.publish_mapped(
            tenant,
            effect_id,
            intent,
            registration,
            device,
            publication,
            timeout,
            tenant,
            &gateway_aor,
        )
    }
    /// Apply a host-validated gateway identity after checking native registration scope.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_mapped(
        &mut self,
        tenant: &str,
        effect_id: &str,
        intent: Intent,
        registration: Option<&CommittedRegistration>,
        device: Option<&DeviceEvent>,
        publication: Option<Publication>,
        timeout: Duration,
        gateway_tenant: &str,
        gateway_aor: &str,
    ) -> Result<Submitted, Error> {
        if matches!(intent.action, BindingAction::None | BindingAction::Wildcard) {
            return if publication.is_none() {
                Ok(Submitted::NoEffect)
            } else {
                Err(Error::Denied)
            };
        }
        if tenant.is_empty()
            || tenant.len() > 128
            || timeout.is_zero()
            || timeout > Duration::from_secs(5)
        {
            return Err(Error::Invalid);
        }
        let registration = registration.ok_or(Error::Denied)?;
        if !super::valid(gateway_tenant, 128) || !super::valid(gateway_aor, 256) {
            return Err(Error::Invalid);
        }
        let device_id = intent.device.ok_or(Error::Denied)?;
        let task = match intent.action {
            BindingAction::Upsert | BindingAction::RevokeDevice => {
                let mut p = publication.ok_or(Error::Denied)?;
                if p.aor != registration.aor
                    || p.binding.device != device_id
                    || p.active != (intent.action == BindingAction::Upsert)
                {
                    return Err(Error::Denied);
                }
                p.aor = gateway_aor.to_owned();
                Task::Publication(p)
            }
            BindingAction::Refresh => {
                if publication.is_some() {
                    return Err(Error::Denied);
                }
                let d = device.ok_or(Error::Denied)?;
                if !d.active
                    || d.tenant != tenant
                    || d.aor != registration.aor
                    || d.registration_revision != registration.revision
                {
                    return Err(Error::Denied);
                }
                Task::Refresh {
                    aor: gateway_aor.to_owned(),
                    device: device_id,
                }
            }
            _ => return Err(Error::Denied),
        };
        if self.pending.contains_key(effect_id) {
            return Err(Error::Duplicate);
        }
        self.journal.reserve(effect_id).map_err(|e| match e {
            super::journal::Error::Duplicate => Error::Duplicate,
            super::journal::Error::Invalid => Error::Invalid,
            _ => Error::Journal,
        })?;
        self.pending.insert(
            effect_id.to_owned(),
            Pending {
                tenant: gateway_tenant.to_owned(),
                task,
                deadline: std::time::Instant::now() + timeout,
                reported_expiry: false,
            },
        );
        Ok(Submitted::ReservationPending)
    }
    /// The native owner commits and journals a wake/cancel intent before network I/O.
    /// The caller must bind `event` to its exact tenant, AoR and transaction.
    pub fn submit_call(
        &mut self,
        tenant: &str,
        effect_id: &str,
        event: CallEvent,
        timeout: Duration,
    ) -> Result<(), Error> {
        let valid_event = match &event {
            CallEvent::Wake {
                call_id,
                callee,
                caller,
                display,
            } => {
                super::valid(call_id, 256)
                    && super::valid(callee, 256)
                    && super::valid(caller, 256)
                    && (display.is_empty() || super::valid(display, 256))
            }
            CallEvent::Cancel { call_id, callee } => {
                super::valid(call_id, 256) && super::valid(callee, 256)
            }
        };
        if !super::valid(tenant, 128)
            || !valid_event
            || timeout.is_zero()
            || timeout > Duration::from_secs(5)
        {
            return Err(Error::Invalid);
        }
        if self.pending.contains_key(effect_id) {
            return Err(Error::Duplicate);
        }
        self.journal.reserve(effect_id).map_err(|e| match e {
            super::journal::Error::Duplicate => Error::Duplicate,
            super::journal::Error::Invalid => Error::Invalid,
            _ => Error::Journal,
        })?;
        self.pending.insert(
            effect_id.to_owned(),
            Pending {
                tenant: tenant.to_owned(),
                task: Task::Call(event),
                deadline: std::time::Instant::now() + timeout,
                reported_expiry: false,
            },
        );
        Ok(())
    }
    /// Poll regularly. Each returned event contains only an effect ID and status.
    /// Journal failure and expiration both suppress the network attempt.
    pub fn poll(
        &mut self,
        still_authorized: impl FnMut(&str) -> bool,
    ) -> Result<Option<(String, Outcome)>, Error> {
        let result = self.poll_once(still_authorized)?;
        // Only a definitive non-send rules out a later gateway cancellation.
        // An uncertain response must keep the same protection as an accepted wake.
        if let Some((
            id,
            Outcome::NotQueued | Outcome::Suppressed | Outcome::Expired | Outcome::JournalFailed,
        )) = &result
        {
            self.journal.release_cancel_slot(id);
        }
        Ok(result)
    }
    fn poll_once(
        &mut self,
        mut still_authorized: impl FnMut(&str) -> bool,
    ) -> Result<Option<(String, Outcome)>, Error> {
        if let Some(reservation) = self.journal.try_recv() {
            let pending = self.pending.remove(&reservation.id).ok_or(Error::Journal)?;
            if pending.reported_expiry {
                return Ok(None);
            }
            if reservation.result.is_err() {
                return Ok(Some((reservation.id, Outcome::JournalFailed)));
            }
            let Some(remaining) = pending
                .deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|d| !d.is_zero())
            else {
                return Ok(Some((reservation.id, Outcome::Expired)));
            };
            if !still_authorized(&reservation.id) {
                return Ok(Some((reservation.id, Outcome::Suppressed)));
            }
            let queued = match pending.task {
                Task::Publication(p) => {
                    self.worker
                        .submit_registration(&pending.tenant, &reservation.id, p, remaining)
                }
                Task::Call(event) => {
                    self.worker
                        .submit_call(&pending.tenant, &reservation.id, event, remaining)
                }
                Task::Refresh { aor, device } => self.worker.submit_refresh(
                    &pending.tenant,
                    &reservation.id,
                    aor,
                    device,
                    remaining,
                ),
            };
            return Ok(Some((
                reservation.id,
                if queued.is_ok() {
                    Outcome::Queued
                } else {
                    Outcome::NotQueued
                },
            )));
        }
        if let Some((id, pending)) = self
            .pending
            .iter_mut()
            .find(|(_, p)| !p.reported_expiry && p.deadline <= std::time::Instant::now())
        {
            pending.reported_expiry = true;
            return Ok(Some((id.clone(), Outcome::Expired)));
        }
        let Some(completion) = self.worker.try_recv() else {
            return Ok(None);
        };
        let outcome = match completion.result {
            Ok(()) => Outcome::Completed,
            Err(CompletionError::Expired) => Outcome::Expired,
            Err(CompletionError::Suppressed) => Outcome::Suppressed,
            Err(CompletionError::Push(
                PushError::Invalid
                | PushError::Denied
                | PushError::Authentication
                | PushError::Capacity,
            )) => Outcome::NotQueued,
            Err(CompletionError::Push(PushError::NoTargets)) => Outcome::NoTargets,
            Err(CompletionError::Push(PushError::UnknownOutcome | PushError::Duplicate)) => {
                Outcome::Unknown
            }
        };
        Ok(Some((completion.effect_id, outcome)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::{GatewayAuth, PushClient, journal::FileJournal, worker::Worker};
    use std::{
        fs,
        io::{Read, Write},
        net::TcpListener,
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicU64, Ordering},
        thread,
        time::Instant,
    };
    static NEXT: AtomicU64 = AtomicU64::new(1);
    fn message() -> Message {
        let text = "REGISTER sip:example.test SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-test\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:a@example.test>\r\nCall-ID: test\r\nCSeq: 1 REGISTER\r\nContact: <sip:a@client.invalid;transport=ws;pn-provider=fcm;pn-prid=synthetic-token;pn-param=project>;+sip.instance=\"<urn:uuid:device>\";expires=120\r\nX-Saylo-Push-Wake: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\nX-authorization-jwt: synthetic-jwt\r\nContent-Length: 0\r\n\r\n";
        Message::parse_datagram(text.as_bytes(), &ParseLimits::default()).unwrap()
    }
    fn directory() -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ksip-publication-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
    fn event<A: Authenticator>(owner: &mut Owner<A>) -> (String, Outcome) {
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(e) = owner.poll(|_| true).unwrap() {
                return e;
            }
            assert!(Instant::now() < end);
            thread::sleep(Duration::from_millis(2));
        }
    }
    #[test]
    fn prepare_strips_push_secrets_and_postcommit_reserves_before_send() {
        let prepared = prepare(&message()).unwrap();
        let text = String::from_utf8(prepared.message.serialize()).unwrap();
        assert!(!text.contains("synthetic-token"));
        assert!(!text.contains("pn-prid"));
        assert!(!text.contains("X-Saylo-Push-Wake"));
        assert!(prepared.wake.is_some());
        let dir = directory();
        let path = dir.join("effects");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let check = path.clone();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            assert_eq!(fs::read_to_string(check).unwrap(), "effect-1\n");
            let mut buf = [0u8; 4096];
            assert!(socket.read(&mut buf).unwrap() > 0);
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let worker = Worker::new(
            PushClient::new(addr, "example.test", GatewayAuth::new(&[1; 32]).unwrap()).unwrap(),
        )
        .unwrap();
        let journal = FileJournal::open(&path).unwrap();
        let mut owner = Owner::new(worker, journal);
        let registration = CommittedRegistration {
            aor: "sip:a@example.test".into(),
            revision: 7,
        };
        let publication = Publication {
            aor: registration.aor.clone(),
            binding: prepared.binding.unwrap(),
            active: true,
        };
        assert_eq!(
            owner.publish(
                "example.test",
                "effect-1",
                prepared.intent,
                Some(&registration),
                None,
                Some(publication),
                Duration::from_secs(2)
            ),
            Ok(Submitted::ReservationPending)
        );
        assert_eq!(event(&mut owner).1, Outcome::Queued);
        assert_eq!(event(&mut owner).1, Outcome::Completed);
        server.join().unwrap();
        drop(owner);
        let mut journal = FileJournal::open(&path).unwrap();
        assert_eq!(
            journal.reserve("effect-1"),
            Err(super::super::journal::Error::Duplicate)
        );
        drop(journal);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn uncommitted_and_wrong_publication_never_claim() {
        let prepared = prepare(&message()).unwrap();
        let dir = directory();
        let path = dir.join("effects");
        let worker = Worker::new(
            PushClient::new(
                "127.0.0.1:12345".parse().unwrap(),
                "example.test",
                GatewayAuth::new(&[1; 32]).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let journal = FileJournal::open(&path).unwrap();
        let mut owner = Owner::new(worker, journal);
        let p = Publication {
            aor: "sip:a@example.test".into(),
            binding: prepared.binding.unwrap(),
            active: true,
        };
        assert_eq!(
            owner.publish(
                "example.test",
                "effect-1",
                prepared.intent,
                None,
                None,
                Some(p),
                Duration::from_secs(1)
            ),
            Err(Error::Denied)
        );
        drop(owner);
        assert_eq!(fs::read_to_string(path).unwrap(), "");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn postclaim_revalidation_suppresses_send_and_remains_reserved() {
        let prepared = prepare(&message()).unwrap();
        let dir = directory();
        let path = dir.join("effects");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let worker = Worker::new(
            PushClient::new(
                listener.local_addr().unwrap(),
                "example.test",
                GatewayAuth::new(&[1; 32]).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let journal = FileJournal::open(&path).unwrap();
        let mut owner = Owner::new(worker, journal);
        let registration = CommittedRegistration {
            aor: "sip:a@example.test".into(),
            revision: 7,
        };
        let publication = Publication {
            aor: registration.aor.clone(),
            binding: prepared.binding.unwrap(),
            active: true,
        };
        owner
            .publish(
                "example.test",
                "denied-effect",
                prepared.intent,
                Some(&registration),
                None,
                Some(publication),
                Duration::from_secs(2),
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some((_, result)) = owner.poll(|_| false).unwrap() {
                assert_eq!(result, Outcome::Suppressed);
                break;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(2));
        }
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
        drop(owner);
        let mut journal = FileJournal::open(&path).unwrap();
        assert_eq!(
            journal.reserve("denied-effect"),
            Err(super::super::journal::Error::Duplicate)
        );
        drop(journal);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn native_registration_uses_explicit_gateway_mapping() {
        let prepared = prepare(&message()).unwrap();
        let dir = directory();
        let path = dir.join("effects");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut bytes = Vec::new();
            let mut buf = [0; 1024];
            loop {
                let n = socket.read(&mut buf).unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
                if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let h = std::str::from_utf8(&bytes[..end]).unwrap();
                    let len: usize = h
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    if bytes.len() >= end + 4 + len {
                        let body: serde_json::Value =
                            serde_json::from_slice(&bytes[end + 4..]).unwrap();
                        assert_eq!(body["tenant"], "public.example");
                        assert_eq!(body["aor"], "sip:a@public.example");
                        break;
                    }
                }
            }
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let worker = Worker::new(
            PushClient::new(addr, "public.example", GatewayAuth::new(&[1; 32]).unwrap()).unwrap(),
        )
        .unwrap();
        let mut owner = Owner::new(worker, FileJournal::open(&path).unwrap());
        let reg = CommittedRegistration {
            aor: "sip:a.customer@public.example".into(),
            revision: 2,
        };
        let publication = Publication {
            aor: reg.aor.clone(),
            binding: prepared.binding.unwrap(),
            active: true,
        };
        assert_eq!(
            owner.publish_mapped(
                "customer",
                "mapped",
                prepared.intent,
                Some(&reg),
                None,
                Some(publication),
                Duration::from_secs(2),
                "public.example",
                "sip:a@public.example"
            ),
            Ok(Submitted::ReservationPending)
        );
        assert_eq!(event(&mut owner).1, Outcome::Queued);
        assert_eq!(event(&mut owner).1, Outcome::Completed);
        server.join().unwrap();
        drop(owner);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn suppressed_wake_keeps_its_id_but_frees_the_last_cancellation_slot() {
        let dir = directory();
        let path = dir.join("effects");
        let records: String = (0..4094).map(|n| format!("seed-{n}\n")).collect();
        fs::write(&path, records).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let worker = Worker::new(
            PushClient::new(
                listener.local_addr().unwrap(),
                "example.test",
                GatewayAuth::new(&[1; 32]).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let mut owner = Owner::new(worker, FileJournal::open(&path).unwrap());
        let id = format!("wake:{}", "a".repeat(64));
        let call = CallEvent::Wake {
            call_id: "call-1".into(),
            callee: "sip:m-a@example.test".into(),
            caller: "sip:a@example.test".into(),
            display: String::new(),
        };
        owner
            .submit_call("example.test", &id, call, Duration::from_secs(2))
            .unwrap();
        assert_eq!(
            owner.journal.reserve("new-reg"),
            Err(super::super::journal::Error::Full)
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(result) = owner.poll(|_| false).unwrap() {
                assert_eq!(result, (id.clone(), Outcome::Suppressed));
                break;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(
            owner.journal.reserve(&id),
            Err(super::super::journal::Error::Duplicate)
        );
        owner.journal.reserve("new-reg").unwrap();
        drop(owner);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn call_effect_is_durably_reserved_before_sending_and_not_replayed() {
        let dir = directory();
        let path = dir.join("effects");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let check = path.clone();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            assert_eq!(fs::read_to_string(check).unwrap(), "wake-1\n");
            let mut data = [0; 4096];
            assert!(socket.read(&mut data).unwrap() > 0);
            socket.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 34\r\n\r\n{\"accepted\":true,\"target_count\":1}").unwrap();
        });
        let worker = Worker::new(
            PushClient::new(addr, "public.example", GatewayAuth::new(&[1; 32]).unwrap()).unwrap(),
        )
        .unwrap();
        let mut owner = Owner::new(worker, FileJournal::open(&path).unwrap());
        let call = CallEvent::Wake {
            call_id: "call-1".into(),
            callee: "sip:m-a@public.example".into(),
            caller: "sip:a@public.example".into(),
            display: "".into(),
        };
        owner
            .submit_call("public.example", "wake-1", call, Duration::from_secs(2))
            .unwrap();
        assert_eq!(event(&mut owner).1, Outcome::Queued);
        assert_eq!(event(&mut owner).1, Outcome::Completed);
        server.join().unwrap();
        drop(owner);
        let mut journal = FileJournal::open(&path).unwrap();
        assert_eq!(
            journal.reserve("wake-1"),
            Err(super::super::journal::Error::Duplicate)
        );
        drop(journal);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn zero_targets_is_not_completed_and_journal_prevents_replay() {
        let dir = directory();
        let path = dir.join("effects");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut bytes = [0; 4096];
            assert!(socket.read(&mut bytes).unwrap() > 0);
            socket.write_all(b"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n22\r\n{\"accepted\":true,\"target_count\":0}\r\n0\r\n\r\n").unwrap();
        });
        let worker = Worker::new(
            PushClient::new(addr, "example.test", GatewayAuth::new(&[1; 32]).unwrap()).unwrap(),
        )
        .unwrap();
        let mut owner = Owner::new(worker, FileJournal::open(&path).unwrap());
        let call = CallEvent::Wake {
            call_id: "call".into(),
            callee: "sip:b@example.test".into(),
            caller: "sip:a@example.test".into(),
            display: String::new(),
        };
        owner
            .submit_call("example.test", "zero-effect", call, Duration::from_secs(2))
            .unwrap();
        assert_eq!(event(&mut owner).1, Outcome::Queued);
        assert_eq!(event(&mut owner).1, Outcome::NoTargets);
        server.join().unwrap();
        drop(owner);
        let mut journal = FileJournal::open(&path).unwrap();
        assert_eq!(
            journal.reserve("zero-effect"),
            Err(super::super::journal::Error::Duplicate)
        );
        drop(journal);
        fs::remove_dir_all(dir).unwrap();
    }
}
