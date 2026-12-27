//! Uncompressed HEP3. The carrier is independent of the SIP transport.
use std::{
    net::{IpAddr, SocketAddr},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
    Tls,
    Ws,
    Wss,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Endpoint,
    Timestamp,
    Metadata,
    Size,
}

pub struct Record<'a> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub transport: Transport,
    pub at: SystemTime,
    pub capture_id: u32,
    pub sip: &'a [u8],
}

impl Record<'_> {
    pub fn encode(
        &self,
        limit: usize,
        auth: Option<&[u8]>,
        correlation: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        let elapsed = self
            .at
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Timestamp)?;
        let sec = u32::try_from(elapsed.as_secs()).map_err(|_| Error::Timestamp)?;
        let usec = elapsed.subsec_micros();
        if self.capture_id == 0
            || self.sip.is_empty()
            || [auth, correlation]
                .into_iter()
                .flatten()
                .any(|v| v.is_empty() || v.len() > 256)
        {
            return Err(Error::Metadata);
        }
        if [self.src, self.dst].iter().any(|a| {
            a.port() == 0
                || a.ip().to_canonical().is_unspecified()
                || a.ip().to_canonical().is_multicast()
        }) {
            return Err(Error::Endpoint);
        }
        let (family, ip_kind, src, dst) =
            match (self.src.ip().to_canonical(), self.dst.ip().to_canonical()) {
                (IpAddr::V4(s), IpAddr::V4(d)) => (2, 3, s.octets().to_vec(), d.octets().to_vec()),
                (IpAddr::V6(s), IpAddr::V6(d)) => (10, 5, s.octets().to_vec(), d.octets().to_vec()),
                _ => return Err(Error::Endpoint),
            };
        let protocol = if self.transport == Transport::Udp {
            17
        } else {
            6
        };
        let fields: [(u16, &[u8]); 13] = [
            (1, &[family]),
            (2, &[protocol]),
            (ip_kind, &src),
            (ip_kind + 1, &dst),
            (7, &self.src.port().to_be_bytes()),
            (8, &self.dst.port().to_be_bytes()),
            (9, &sec.to_be_bytes()),
            (10, &usec.to_be_bytes()),
            (11, &[1]),
            (12, &self.capture_id.to_be_bytes()),
            (14, auth.unwrap_or_default()),
            (17, correlation.unwrap_or_default()),
            (15, self.sip),
        ];
        let present = fields.iter().filter(|(_, bytes)| !bytes.is_empty());
        let size = present
            .clone()
            .try_fold(6u16, |sum, (_, v)| {
                let len = u16::try_from(v.len()).ok()?;
                sum.checked_add(6)?.checked_add(len)
            })
            .ok_or(Error::Size)?;
        if usize::from(size) > limit {
            return Err(Error::Size);
        }
        let mut frame = Vec::with_capacity(size.into());
        frame.extend(b"HEP3");
        frame.extend(size.to_be_bytes());
        for (id, bytes) in present {
            frame.extend([0, 0]);
            frame.extend(id.to_be_bytes());
            frame.extend(((bytes.len() + 6) as u16).to_be_bytes());
            frame.extend_from_slice(bytes);
        }
        Ok(frame)
    }
}
