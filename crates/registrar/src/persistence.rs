//! Versioned bounded registrar snapshots. Storage, fsync, atomic replacement,
//! writer fencing, authenticated integrity and the trusted generation are host
//! responsibilities. A checksum detects corruption, not malicious modification.
use super::{Binding, ContactMetadata, Record, Registrar, Sequence, valid_method, valid_uri};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    net::IpAddr,
};

const MAGIC: &[u8; 8] = b"KSIPREG1";
const MAX_BYTES: usize = 4 * 1024 * 1024;
const HASH: usize = 32;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotError {
    Invalid,
    TooLarge,
    Io,
    Clock,
    StaleGeneration,
    NonEmpty,
    Overflow,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotStats {
    pub aors: usize,
    pub bindings: usize,
    pub skipped: usize,
}

fn direct_udp(uri: &str) -> bool {
    if !valid_uri(uri) || !uri.starts_with("sip:") {
        return false;
    }
    let rest = &uri[4..];
    let mut parts = rest.split(';');
    let authority = parts.next().unwrap_or("");
    let Some((_, host)) = authority.rsplit_once('@') else {
        return false;
    };
    if let Some(parameter) = parts.next()
        && (!parameter.eq_ignore_ascii_case("transport=udp") || parts.next().is_some())
    {
        return false;
    }
    let ip = if let Some(v6) = host.strip_prefix('[') {
        let Some((ip, _)) = v6.split_once(']') else {
            return false;
        };
        ip.parse::<IpAddr>()
    } else {
        host.split(':').next().unwrap_or("").parse::<IpAddr>()
    };
    ip.is_ok_and(|ip| match ip {
        IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
        IpAddr::V6(ip) => {
            !ip.is_unspecified() && !ip.is_multicast() && ip.to_ipv4_mapped().is_none()
        }
    })
}
fn eligible(binding: &Binding, meta: &ContactMetadata) -> bool {
    binding.flow.is_none()
        && meta.flow_id.is_none()
        && meta.received.is_none()
        && meta.path.is_empty()
        && meta.outbound_instance.is_none()
        && meta.outbound_reg_id.is_none()
        && direct_udp(&binding.uri)
}
struct Encoder(Vec<u8>);
impl Encoder {
    fn add(&mut self, v: &[u8]) -> Result<(), SnapshotError> {
        if self
            .0
            .len()
            .checked_add(v.len())
            .is_none_or(|n| n > MAX_BYTES - HASH)
        {
            return Err(SnapshotError::TooLarge);
        }
        self.0.extend_from_slice(v);
        Ok(())
    }
    fn u16(&mut self, v: usize) -> Result<(), SnapshotError> {
        self.add(
            &u16::try_from(v)
                .map_err(|_| SnapshotError::TooLarge)?
                .to_be_bytes(),
        )
    }
    fn u32(&mut self, v: u32) -> Result<(), SnapshotError> {
        self.add(&v.to_be_bytes())
    }
    fn u64(&mut self, v: u64) -> Result<(), SnapshotError> {
        self.add(&v.to_be_bytes())
    }
    fn string(&mut self, v: &str) -> Result<(), SnapshotError> {
        self.u16(v.len())?;
        self.add(v.as_bytes())
    }
}
struct Decoder<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Decoder<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], SnapshotError> {
        let end = self.pos.checked_add(n).ok_or(SnapshotError::Invalid)?;
        let out = self
            .bytes
            .get(self.pos..end)
            .ok_or(SnapshotError::Invalid)?;
        self.pos = end;
        Ok(out)
    }
    fn u16(&mut self) -> Result<usize, SnapshotError> {
        Ok(usize::from(u16::from_be_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| SnapshotError::Invalid)?,
        )))
    }
    fn u32(&mut self) -> Result<u32, SnapshotError> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| SnapshotError::Invalid)?,
        ))
    }
    fn u64(&mut self) -> Result<u64, SnapshotError> {
        Ok(u64::from_be_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| SnapshotError::Invalid)?,
        ))
    }
    fn string(&mut self, max: usize) -> Result<String, SnapshotError> {
        let n = self.u16()?;
        if n == 0 || n > max {
            return Err(SnapshotError::Invalid);
        }
        Ok(std::str::from_utf8(self.take(n)?)
            .map_err(|_| SnapshotError::Invalid)?
            .to_owned())
    }
}
fn wall_deadline(expiry: u64, monotonic: u64, wall: u64) -> Result<u64, SnapshotError> {
    wall.checked_add(expiry.checked_sub(monotonic).ok_or(SnapshotError::Clock)?)
        .ok_or(SnapshotError::Overflow)
}
fn monotonic_deadline(
    expiry_wall: u64,
    now_wall: u64,
    monotonic: u64,
) -> Result<Option<u64>, SnapshotError> {
    if expiry_wall <= now_wall {
        return Ok(None);
    }
    monotonic
        .checked_add(expiry_wall - now_wall)
        .map(Some)
        .ok_or(SnapshotError::Overflow)
}
impl Registrar {
    /// Write a complete snapshot to caller-controlled storage. `allow` must be a
    /// pure host policy authorizing the exact AoR and numeric UDP contact; denied
    /// or flow/NAT-dependent contacts are omitted. The host must atomically sync
    /// the completed bytes and maintain an independent generation fence.
    pub fn write_snapshot<W: Write>(
        &self,
        now: u64,
        wall: u64,
        generation: u64,
        mut output: W,
        allow: impl Fn(&str, &str) -> bool,
    ) -> Result<SnapshotStats, SnapshotError> {
        if now < self.last_now {
            return Err(SnapshotError::Clock);
        }
        if generation == 0 {
            return Err(SnapshotError::Invalid);
        }
        let mut bytes = Encoder(Vec::new());
        bytes.add(MAGIC)?;
        bytes.u64(generation)?;
        bytes.u64(wall)?;
        bytes.u16(self.records.len())?;
        let mut stats = SnapshotStats {
            aors: self.records.len(),
            bindings: 0,
            skipped: 0,
        };
        for (aor, record) in &self.records {
            bytes.string(aor)?;
            bytes.u64(record.revision)?;
            let contacts: Vec<_> = record
                .contacts
                .values()
                .filter(|binding| binding.expires_at > now)
                .filter_map(|binding| {
                    let meta = record
                        .metadata
                        .get(&binding.uri)
                        .cloned()
                        .unwrap_or_default();
                    if eligible(binding, &meta) && allow(aor, &binding.uri) {
                        Some((binding, meta))
                    } else {
                        stats.skipped += 1;
                        None
                    }
                })
                .collect();
            bytes.u16(contacts.len())?;
            for (binding, meta) in contacts {
                bytes.string(&binding.uri)?;
                bytes.u16(usize::from(binding.q))?;
                bytes.u64(wall_deadline(binding.expires_at, now, wall)?)?;
                bytes.u16(meta.methods.len())?;
                for method in meta.methods {
                    bytes.string(&method)?;
                }
                stats.bindings += 1;
            }
            let seq: Vec<_> = record
                .sequences
                .iter()
                .filter(|(_, s)| s.retain_until > now)
                .collect();
            bytes.u16(seq.len())?;
            for (call_id, sequence) in seq {
                bytes.string(call_id)?;
                bytes.u32(sequence.cseq)?;
                bytes.u64(wall_deadline(sequence.retain_until, now, wall)?)?;
            }
        }
        let digest = Sha256::digest(&bytes.0);
        bytes.0.extend_from_slice(&digest);
        output.write_all(&bytes.0).map_err(|_| SnapshotError::Io)?;
        Ok(stats)
    }
    /// Restore only a pristine, host-configured registrar. `expected_generation`
    /// must come from an independent trusted durable fence; wall clock rollback is
    /// rejected. A denied contact or invalid record rejects the entire snapshot.
    pub fn restore_snapshot<R: Read>(
        &mut self,
        now: u64,
        wall: u64,
        expected_generation: u64,
        input: R,
        allow: impl Fn(&str, &str) -> bool,
    ) -> Result<SnapshotStats, SnapshotError> {
        if self.records.values().any(|r| {
            r.revision != 0
                || !r.contacts.is_empty()
                || !r.sequences.is_empty()
                || !r.metadata.is_empty()
        }) || self.last_now != 0
        {
            return Err(SnapshotError::NonEmpty);
        }
        let mut bytes = Vec::new();
        input
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| SnapshotError::Io)?;
        if bytes.len() > MAX_BYTES {
            return Err(SnapshotError::TooLarge);
        }
        if bytes.len() < MAGIC.len() + 8 + 8 + 2 + HASH {
            return Err(SnapshotError::Invalid);
        }
        let end = bytes.len() - HASH;
        if Sha256::digest(&bytes[..end]).as_slice() != &bytes[end..] {
            return Err(SnapshotError::Invalid);
        }
        let mut d = Decoder {
            bytes: &bytes[..end],
            pos: 0,
        };
        if d.take(MAGIC.len())? != MAGIC {
            return Err(SnapshotError::Invalid);
        }
        let generation = d.u64()?;
        if generation == 0 || generation != expected_generation {
            return Err(SnapshotError::StaleGeneration);
        }
        let saved_wall = d.u64()?;
        if wall < saved_wall {
            return Err(SnapshotError::Clock);
        }
        let count = d.u16()?;
        if count != self.records.len() {
            return Err(SnapshotError::Invalid);
        }
        let mut records = BTreeMap::new();
        let mut stats = SnapshotStats {
            aors: count,
            bindings: 0,
            skipped: 0,
        };
        for _ in 0..count {
            let aor = d.string(512)?;
            if !self.records.contains_key(&aor) || records.contains_key(&aor) {
                return Err(SnapshotError::Invalid);
            }
            let revision = d.u64()?;
            let contact_count = d.u16()?;
            if contact_count > self.limits.max_contacts_per_aor
                || (contact_count > 0 && revision == 0)
            {
                return Err(SnapshotError::Invalid);
            }
            let mut record = Record {
                revision,
                ..Default::default()
            };
            let mut seen = BTreeSet::new();
            for _ in 0..contact_count {
                let uri = d.string(512)?;
                let q = d.u16()?;
                let expiry = d.u64()?;
                if !direct_udp(&uri)
                    || !allow(&aor, &uri)
                    || !seen.insert(uri.clone())
                    || q > 1000
                    || expiry <= saved_wall
                    || expiry - saved_wall > u64::from(self.limits.max_expiry_seconds)
                {
                    return Err(SnapshotError::Invalid);
                }
                let count = d.u16()?;
                if count > 16 {
                    return Err(SnapshotError::Invalid);
                }
                let mut methods = Vec::with_capacity(count);
                for _ in 0..count {
                    let method = d.string(32)?;
                    if !valid_method(&method) {
                        return Err(SnapshotError::Invalid);
                    }
                    methods.push(method);
                }
                if let Some(expires_at) = monotonic_deadline(expiry, wall, now)? {
                    record.contacts.insert(
                        uri.clone(),
                        Binding {
                            uri: uri.clone(),
                            q: q as u16,
                            flow: None,
                            expires_at,
                        },
                    );
                    if !methods.is_empty() {
                        record.metadata.insert(
                            uri,
                            ContactMetadata {
                                methods,
                                ..Default::default()
                            },
                        );
                    }
                    stats.bindings += 1;
                } else {
                    stats.skipped += 1;
                }
            }
            let seq_count = d.u16()?;
            if seq_count > self.limits.max_call_ids_per_aor || (seq_count > 0 && revision == 0) {
                return Err(SnapshotError::Invalid);
            }
            let mut ids = BTreeSet::new();
            for _ in 0..seq_count {
                let call_id = d.string(128)?;
                let cseq = d.u32()?;
                let deadline = d.u64()?;
                if !super::valid_text(&call_id, 128)
                    || !ids.insert(call_id.clone())
                    || cseq > 2_147_483_647
                    || deadline <= saved_wall
                    || deadline - saved_wall
                        > u64::from(self.limits.max_expiry_seconds)
                            + u64::from(self.limits.replay_window_seconds)
                {
                    return Err(SnapshotError::Invalid);
                }
                if let Some(retain_until) = monotonic_deadline(deadline, wall, now)? {
                    record
                        .sequences
                        .insert(call_id, Sequence { cseq, retain_until });
                }
            }
            records.insert(aor, record);
        }
        if d.pos != end || records.len() != self.records.len() {
            return Err(SnapshotError::Invalid);
        }
        self.records = records;
        self.last_now = now;
        Ok(stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Changes, ContactUpdate, Error, Limits, Registration};
    use std::{collections::BTreeMap, num::NonZeroU64};
    const AOR: &str = "sip:alice@lab.invalid";
    const UDP: &str = "sip:alice@192.0.2.10:5060;transport=udp";
    const WS: &str = "sip:alice@192.0.2.11:5060;transport=ws";
    const NAT: &str = "sip:alice@192.0.2.12:5060;transport=udp";
    fn registrar() -> Registrar {
        Registrar::new(Limits::default(), &[AOR]).unwrap()
    }
    fn populated() -> Registrar {
        let mut r = registrar();
        let flow = NonZeroU64::new(77).unwrap();
        let items = vec![
            ContactUpdate {
                uri: UDP.into(),
                expires: 60,
                q: 800,
                flow: None,
            },
            ContactUpdate {
                uri: WS.into(),
                expires: 60,
                q: 1000,
                flow: Some(flow.to_string()),
            },
            ContactUpdate {
                uri: NAT.into(),
                expires: 60,
                q: 500,
                flow: None,
            },
        ];
        let meta = BTreeMap::from([
            (
                UDP.into(),
                ContactMetadata {
                    methods: vec!["INVITE".into()],
                    ..Default::default()
                },
            ),
            (
                WS.into(),
                ContactMetadata {
                    flow_id: Some(flow),
                    ..Default::default()
                },
            ),
            (
                NAT.into(),
                ContactMetadata {
                    received: Some("198.51.100.7:4000".parse().unwrap()),
                    ..Default::default()
                },
            ),
        ]);
        r.register_with_metadata(
            1,
            AOR,
            Registration {
                aor: AOR.into(),
                call_id: "call-1".into(),
                cseq: 12,
                updates: Changes::Contacts(items),
            },
            meta,
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        r
    }
    fn snapshot() -> Vec<u8> {
        let mut output = Vec::new();
        let stats = populated()
            .write_snapshot(10, 1000, 7, &mut output, |a, c| a == AOR && c == UDP)
            .unwrap();
        assert_eq!(
            stats,
            SnapshotStats {
                aors: 1,
                bindings: 1,
                skipped: 2
            }
        );
        output
    }
    #[test]
    fn recovers_only_host_approved_direct_udp_without_flow_authority() {
        let bytes = snapshot();
        let mut r = registrar();
        let stats = r
            .restore_snapshot(5, 1010, 7, &bytes[..], |a, c| a == AOR && c == UDP)
            .unwrap();
        assert_eq!(stats.bindings, 1);
        let view = r.snapshot(5, AOR, Some("INVITE")).unwrap();
        assert_eq!(view.revision, 1);
        assert_eq!(view.bindings.len(), 1);
        let binding = &view.bindings[0];
        assert_eq!(binding.binding.uri, UDP);
        assert_eq!(binding.binding.expires_at, 46);
        assert!(binding.binding.flow.is_none());
        assert!(
            binding.metadata.flow_id.is_none()
                && binding.metadata.received.is_none()
                && binding.metadata.path.is_empty()
                && binding.metadata.outbound_instance.is_none()
        );
        assert!(
            r.snapshot(5, AOR, Some("MESSAGE"))
                .unwrap()
                .bindings
                .is_empty()
        );
        assert_eq!(r.recheck(5, AOR, 0, None), Err(Error::StaleRevision));
        let stale = Registration {
            aor: AOR.into(),
            call_id: "call-1".into(),
            cseq: 12,
            updates: Changes::Wildcard,
        };
        assert_eq!(r.register(5, AOR, stale), Err(Error::StaleSequence));
        assert_eq!(r.lookup(4, AOR), Err(Error::ClockRegression));
        assert!(r.lookup(46, AOR).unwrap().is_empty());
    }
    #[test]
    fn stale_generation_clock_corruption_and_unauthorized_snapshot_fail_atomically() {
        let bytes = snapshot();
        let mut target = registrar();
        assert_eq!(
            target.restore_snapshot(1, 1001, 8, &bytes[..], |_, _| true),
            Err(SnapshotError::StaleGeneration)
        );
        assert_eq!(
            target.restore_snapshot(1, 999, 7, &bytes[..], |_, _| true),
            Err(SnapshotError::Clock)
        );
        assert_eq!(
            target.restore_snapshot(1, 1001, 7, &bytes[..], |_, _| false),
            Err(SnapshotError::Invalid)
        );
        let mut damaged = bytes.clone();
        damaged[10] ^= 1;
        assert_eq!(
            target.restore_snapshot(1, 1001, 7, &damaged[..], |_, _| true),
            Err(SnapshotError::Invalid)
        );
        assert_eq!(
            target.restore_snapshot(1, 1001, 7, &bytes[..bytes.len() - 1], |_, _| true),
            Err(SnapshotError::Invalid)
        );
        assert!(target.lookup(0, AOR).unwrap().is_empty());
        target
            .restore_snapshot(1, 1001, 7, &bytes[..], |_, _| true)
            .unwrap();
        assert_eq!(
            target.restore_snapshot(1, 1001, 7, &bytes[..], |_, _| true),
            Err(SnapshotError::NonEmpty)
        );
    }
    #[test]
    fn expired_snapshot_entries_are_not_resurrected_and_oversize_is_rejected() {
        let bytes = snapshot();
        let mut target = registrar();
        let stats = target
            .restore_snapshot(5, 1100, 7, &bytes[..], |_, _| true)
            .unwrap();
        assert_eq!(stats.bindings, 0);
        assert_eq!(stats.skipped, 1);
        assert!(target.lookup(5, AOR).unwrap().is_empty());
        let mut fresh = registrar();
        let oversized = vec![0; MAX_BYTES + 1];
        assert_eq!(
            fresh.restore_snapshot(1, 1000, 7, &oversized[..], |_, _| true),
            Err(SnapshotError::TooLarge)
        );
    }
    #[test]
    fn destination_must_be_explicit_ip_and_authorized_on_both_sides() {
        for uri in [
            "sip:alice@pbx.invalid;transport=udp",
            "sip:alice@192.0.2.10;transport=tcp",
            "sips:alice@192.0.2.10",
            "sip:alice@0.0.0.0",
        ] {
            assert!(!direct_udp(uri));
        }
        assert!(direct_udp("sip:alice@192.0.2.10;transport=udp"));
        let mut bytes = Vec::new();
        let stats = populated()
            .write_snapshot(10, 1000, 7, &mut bytes, |_, _| false)
            .unwrap();
        assert_eq!(stats.bindings, 0);
        assert_eq!(stats.skipped, 3);
        let mut target = registrar();
        target
            .restore_snapshot(1, 1000, 7, &bytes[..], |_, _| true)
            .unwrap();
        assert!(target.lookup(1, AOR).unwrap().is_empty());
    }
    #[test]
    fn snapshot_survives_file_reopen_after_sync() {
        let path =
            std::env::temp_dir().join(format!("ksip-registrar-snapshot-{}", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        populated()
            .write_snapshot(10, 1000, 7, &mut file, |_, uri| uri == UDP)
            .unwrap();
        file.sync_all().unwrap();
        drop(file);
        let file = std::fs::File::open(&path).unwrap();
        let mut fresh = registrar();
        fresh
            .restore_snapshot(5, 1005, 7, file, |_, uri| uri == UDP)
            .unwrap();
        assert_eq!(fresh.lookup(5, AOR).unwrap().len(), 1);
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn checksum_valid_unsafe_transport_and_wrong_allowlist_are_rejected() {
        let mut bytes = snapshot();
        let offset = bytes
            .windows(b"transport=udp".len())
            .position(|w| w == b"transport=udp")
            .unwrap();
        bytes[offset + "transport=".len()..offset + "transport=udp".len()].copy_from_slice(b"tcp");
        let end = bytes.len() - HASH;
        let hash = Sha256::digest(&bytes[..end]);
        bytes[end..].copy_from_slice(&hash);
        let mut target = registrar();
        assert_eq!(
            target.restore_snapshot(1, 1001, 7, &bytes[..], |_, _| true),
            Err(SnapshotError::Invalid)
        );
        let mut other = Registrar::new(Limits::default(), &["sip:other@lab.invalid"]).unwrap();
        assert_eq!(
            other.restore_snapshot(1, 1001, 7, &snapshot()[..], |_, _| true),
            Err(SnapshotError::Invalid)
        );
    }
}
