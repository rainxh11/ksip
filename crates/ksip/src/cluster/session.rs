//! Packet-owner session for a supervisor-fenced, same-host registrar pair.
use super::{Error, Owner, RemoteContact, Scope, delivery, host, publisher};
use crate::registration;
use ksip_config::RegistrarCluster;
use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    num::NonZeroU64,
    path::Path,
    sync::mpsc::{self, Receiver, TryRecvError},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct OwnerSide {
    listener: std::os::unix::net::UnixListener,
    delivery_listener: std::os::unix::net::UnixListener,
    outbox: Option<host::Outbox>,
    delivery: Option<delivery::ReceiverQueue>,
    publisher: publisher::Publisher,
    last_send: Option<Instant>,
    dirty: bool,
}
struct ReplicaSide {
    ready: Option<Receiver<io::Result<(host::Replica, delivery::Sender)>>>,
    replica: Option<host::Replica>,
    sender: Option<delivery::Sender>,
    queue: VecDeque<(Instant, delivery::Request)>,
    rejected: u64,
}
enum Side {
    Owner(Box<OwnerSide>),
    Replica(Box<ReplicaSide>),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionError;
/// Own on the SIP packet loop. All socket and checkpoint I/O run in workers.
pub struct Session {
    local: Owner,
    peer: host::Peer,
    scopes: Vec<Scope>,
    side: Side,
    failed: bool,
    wall_origin: u64,
    started: Instant,
}
impl Session {
    pub fn start(config: &RegistrarCluster, wall_origin: u64) -> io::Result<Self> {
        let number = |n| NonZeroU64::new(n).ok_or(io::ErrorKind::InvalidInput);
        let local = Owner {
            node: number(config.node)?,
            epoch: number(config.epoch)?,
        };
        let peer = host::Peer {
            owner: Owner {
                node: number(config.peer_node)?,
                epoch: number(config.peer_epoch)?,
            },
            uid: config.peer_uid,
            pid: config.peer_pid,
        };
        // SAFETY: geteuid has no arguments and no pointer access.
        if peer.uid != unsafe { libc::geteuid() } {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let scopes: Vec<_> = config
            .aors
            .iter()
            .map(|a| Scope::new(&config.tenant, a).map_err(|_| io::ErrorKind::InvalidInput))
            .collect::<Result<_, _>>()?;
        let dir = host::PrivateDir::open(Path::new(&config.socket_dir))?;
        let side = if config.role == "owner" {
            let listener = host::bind(&dir)?;
            let delivery_listener = host::bind_delivery(&dir)?;
            Side::Owner(Box::new(OwnerSide {
                listener,
                delivery_listener,
                outbox: None,
                delivery: None,
                publisher: publisher::Publisher::new(local, wall_origin)
                    .map_err(|_| io::ErrorKind::InvalidInput)?,
                last_send: None,
                dirty: true,
            }))
        } else if config.role == "replica" {
            let checkpoint = config
                .checkpoint_dir
                .clone()
                .ok_or(io::ErrorKind::InvalidInput)?;
            let allowed = scopes.clone();
            let (tx, rx) = mpsc::sync_channel(1);
            thread::Builder::new()
                .name("ksip-cluster-connect".into())
                .spawn(move || {
                    let result = (|| {
                        let store = host::DiskStore::open(Path::new(&checkpoint), peer.owner)?;
                        let deadline = Instant::now() + Duration::from_secs(10);
                        let stream = loop {
                            match host::connect(&dir, peer) {
                                Ok(s) => break s,
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                                    ) && Instant::now() < deadline =>
                                {
                                    thread::sleep(Duration::from_millis(100))
                                }
                                Err(e) => return Err(e),
                            }
                        };
                        let delivery_stream = host::connect_delivery(&dir, peer)?;
                        let inbox = host::Inbox::start(stream)?;
                        let replica = host::Replica::new(local, peer.owner, inbox, store, allowed)
                            .map_err(|_| io::ErrorKind::InvalidData)?;
                        Ok((
                            replica,
                            delivery::Sender::start(delivery_stream, peer.owner)?,
                        ))
                    })();
                    let _ = tx.send(result);
                })?;
            Side::Replica(Box::new(ReplicaSide {
                ready: Some(rx),
                replica: None,
                sender: None,
                queue: VecDeque::new(),
                rejected: 0,
            }))
        } else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        Ok(Self {
            local,
            peer,
            scopes,
            side,
            failed: false,
            wall_origin,
            started: Instant::now(),
        })
    }
    /// Invoke every packet loop iteration. Registration changes are read only
    /// after native commit and natural expiry is reflected on the next tick.
    pub fn tick(
        &mut self,
        registrar: &mut registration::Server,
        mono_now: u64,
    ) -> Result<(), SessionError> {
        if self.failed {
            return Err(SessionError);
        }
        let clock_valid = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|wall| {
                self.wall_origin
                    .checked_add(mono_now)
                    .map(|expected| expected.abs_diff(wall.as_secs()) <= 2)
            })
            .unwrap_or(false);
        if !clock_valid {
            self.failed = true;
            return Err(SessionError);
        }
        let result = match &mut self.side {
            Side::Owner(owner) => (|| -> Result<(), ()> {
                for scope in &self.scopes {
                    let (revision, bindings) = registrar
                        .cluster_snapshot(scope.aor(), mono_now)
                        .map_err(|_| ())?;
                    owner.dirty |= owner
                        .publisher
                        .update(scope.clone(), revision, bindings, mono_now)
                        .map_err(|_| ())?;
                }
                if owner.outbox.is_none() {
                    match host::accept(&owner.listener, self.peer) {
                        Ok(s) => {
                            owner.outbox = Some(host::Outbox::start(s, self.local).map_err(|_| ())?)
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                        Err(_) => return Err(()),
                    }
                }
                if owner.delivery.is_none() {
                    match host::accept(&owner.delivery_listener, self.peer) {
                        Ok(s) => {
                            owner.delivery = Some(
                                delivery::ReceiverQueue::start(s, self.local, self.scopes.clone())
                                    .map_err(|_| ())?,
                            )
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                        Err(_) => return Err(()),
                    }
                }
                if let Some(outbox) = &mut owner.outbox {
                    let _ = outbox.poll().map_err(|_| ())?;
                    let elapsed = owner.last_send.map(|t| t.elapsed());
                    let due = elapsed.is_none_or(|d| d >= Duration::from_secs(1))
                        || (owner.dirty
                            && elapsed.is_some_and(|d| d >= Duration::from_millis(250)));
                    if due {
                        match outbox.submit(&owner.publisher.checkpoint().map_err(|_| ())?) {
                            Ok(()) => {
                                owner.last_send = Some(Instant::now());
                                owner.dirty = false;
                            }
                            Err(super::reconcile::Failure::Busy) => (),
                            Err(_) => return Err(()),
                        }
                    }
                }
                Ok(())
            })(),
            Side::Replica(replica) => (|| -> Result<(), ()> {
                if let Some(rx) = &replica.ready {
                    match rx.try_recv() {
                        Ok(Ok((remote, sender))) => {
                            replica.replica = Some(remote);
                            replica.sender = Some(sender);
                            replica.ready = None;
                        }
                        Ok(Err(_)) | Err(TryRecvError::Disconnected) => return Err(()),
                        Err(TryRecvError::Empty) => (),
                    }
                }
                if let Some(remote) = &mut replica.replica {
                    let _ = remote.poll().map_err(|_| ())?;
                }
                if let Some(sender) = &mut replica.sender {
                    if let Some(false) = sender.poll().map_err(|_| ())? {
                        replica.rejected = replica.rejected.saturating_add(1);
                    }
                    if let Some((queued, request)) = replica.queue.front() {
                        if queued.elapsed() >= Duration::from_secs(1) {
                            return Err(());
                        }
                        match sender.submit(request) {
                            Ok(()) => {
                                replica.queue.pop_front();
                            }
                            Err(delivery::Failure::Busy) => (),
                            Err(_) => return Err(()),
                        }
                    }
                }
                Ok(())
            })(),
        };
        if result.is_err() {
            self.failed = true;
        }
        result.map_err(|_| SessionError)
    }
    pub fn contacts(&mut self, scope: &Scope, wall_now: u64) -> Result<Vec<RemoteContact>, Error> {
        if self.failed {
            return Err(Error::NeedsReconciliation);
        }
        match &mut self.side {
            Side::Replica(side) => side
                .replica
                .as_mut()
                .ok_or(Error::NeedsReconciliation)?
                .contacts(scope, wall_now),
            _ => Err(Error::NotLocal),
        }
    }
    /// A live remote owner's durably committed explicit empty registration.
    pub fn offline(&mut self, scope: &Scope, wall_now: u64) -> Result<Option<(Owner, u64)>, Error> {
        if self.failed {
            return Err(Error::NeedsReconciliation);
        }
        let valid = self
            .wall_origin
            .checked_add(self.started.elapsed().as_secs())
            .is_some_and(|expected| expected.abs_diff(wall_now) <= 2)
            && SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .is_some_and(|current| current.as_secs().abs_diff(wall_now) <= 2);
        if !valid {
            self.failed = true;
            return Err(Error::ClockRegression);
        }
        match &mut self.side {
            Side::Replica(side) => side
                .replica
                .as_mut()
                .ok_or(Error::NeedsReconciliation)?
                .offline(scope, wall_now),
            _ => Err(Error::NotLocal),
        }
    }
    pub fn rejected_deliveries(&self) -> u64 {
        match &self.side {
            Side::Replica(side) => side.rejected,
            _ => 0,
        }
    }
    pub fn submit_delivery(&mut self, request: delivery::Request) -> Result<(), delivery::Failure> {
        if self.failed {
            return Err(delivery::Failure::Unavailable);
        }
        if request.owner() != self.peer.owner || !self.scopes.contains(request.scope()) {
            return Err(delivery::Failure::Invalid);
        }
        match &mut self.side {
            Side::Replica(side) if side.sender.is_some() && side.queue.len() < 16 => {
                side.queue.push_back((Instant::now(), request));
                Ok(())
            }
            Side::Replica(_) => Err(delivery::Failure::Busy),
            _ => Err(delivery::Failure::Invalid),
        }
    }
    pub fn take_delivery(&mut self) -> Result<Option<delivery::Pending>, delivery::Failure> {
        if self.failed {
            return Err(delivery::Failure::Unavailable);
        }
        let result = match &mut self.side {
            Side::Owner(side) => match &mut side.delivery {
                Some(queue) => queue.poll(),
                None => Ok(None),
            },
            _ => Err(delivery::Failure::Invalid),
        };
        if matches!(result, Err(delivery::Failure::Unavailable)) {
            self.failed = true;
        }
        result
    }
    pub fn recheck(
        &self,
        scope: &Scope,
        revision: u64,
        flow: NonZeroU64,
        mono_now: u64,
    ) -> Result<(&str, SocketAddr, u64), Error> {
        if self.failed {
            return Err(Error::NeedsReconciliation);
        }
        match &self.side {
            Side::Owner(side) => side.publisher.recheck(scope, revision, flow, mono_now),
            _ => Err(Error::NotLocal),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_requires_ready_replica_and_fences_clock_regression() {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let local = Owner {
            node: NonZeroU64::new(1).unwrap(),
            epoch: NonZeroU64::new(1).unwrap(),
        };
        let remote = Owner {
            node: NonZeroU64::new(2).unwrap(),
            epoch: NonZeroU64::new(3).unwrap(),
        };
        let scope = Scope::new("test", "sip:bob@lab.invalid").unwrap();
        let mut session = Session {
            local,
            peer: host::Peer {
                owner: remote,
                uid: 1,
                pid: 1,
            },
            scopes: vec![scope.clone()],
            side: Side::Replica(Box::new(ReplicaSide {
                ready: None,
                replica: None,
                sender: None,
                queue: VecDeque::new(),
                rejected: 0,
            })),
            failed: false,
            wall_origin: wall,
            started: Instant::now(),
        };
        assert_eq!(
            session.offline(&scope, wall),
            Err(Error::NeedsReconciliation)
        );
        assert_eq!(
            session.offline(&scope, wall - 10),
            Err(Error::ClockRegression)
        );
        assert_eq!(
            session.offline(&scope, wall),
            Err(Error::NeedsReconciliation)
        );
    }
}
