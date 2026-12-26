//! Bounded aliases for the proxy's own route on one admitted access dialog.
use ksip::access::calls::Direction;
use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::{TransactionId, flow::Endpoint};
use ring::rand::{SecureRandom, SystemRandom};
use std::num::NonZeroU64;

const MAX_ROUTES: usize = 512;
const MAX_TAGS: usize = 64;
const INITIAL_TTL: u64 = 213_000;
const DIALOG_TTL: u64 = 3_600_000;
struct Tag {
    value: String,
    confirmed: bool,
}
struct Route {
    reservation: u64,
    alias: String,
    call_id: String,
    from_tag: String,
    source: Endpoint,
    destination: Option<Endpoint>,
    native: Option<(NonZeroU64, Direction, TransactionId)>,
    core: String,
    face: String,
    tags: Vec<Tag>,
    expires: u64,
}
pub(super) struct Routes {
    routes: Vec<Route>,
}
pub(super) struct Egress<'a> {
    pub reservation: u64,
    pub native: (NonZeroU64, Direction, TransactionId),
    pub peer: Endpoint,
    pub core: &'a str,
    pub face: &'a str,
    pub now: u64,
}

fn rewrite(
    m: &Message,
    name: &str,
    expected: &str,
    replacement: &str,
) -> Result<Message, &'static str> {
    let start = match m.start_line() {
        StartLine::Request { method, uri } => format!("{method} {uri} SIP/2.0\r\n"),
        StartLine::Response { status, reason } => format!("SIP/2.0 {status} {reason}\r\n"),
    };
    let mut out = start.into_bytes();
    let mut found = false;
    for (key, value) in m.headers() {
        let value = if key.eq_ignore_ascii_case(name) {
            if found || value.trim() != expected {
                return Err("invalid private route");
            }
            found = true;
            replacement
        } else {
            value
        };
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !found {
        return Err("missing private route");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(m.body());
    Message::parse_datagram(&out, &ParseLimits::default()).map_err(|_| "invalid private route")
}
fn alias(uri: &str, token: &str) -> Result<String, &'static str> {
    let tail = uri.strip_prefix("sip:").ok_or("invalid face")?;
    Ok(format!("<sip:{token}@{tail}>"))
}
impl Routes {
    pub fn new() -> Self {
        Self { routes: Vec::new() }
    }
    pub fn stage(
        &mut self,
        reservation: u64,
        source: Endpoint,
        message: &Message,
        now: u64,
    ) -> Result<(), &'static str> {
        let f = message
            .transaction_fields()
            .map_err(|_| "invalid route request")?;
        if f.cseq_method != "INVITE" || f.to_tag.is_some() {
            return Ok(());
        }
        if f.call_id.len() > 512 || f.from_tag.is_none_or(|tag| tag.len() > 128) {
            return Err("invalid route identity");
        }
        if message.header_values("route").next().is_some()
            || message.header_values("record-route").next().is_some()
        {
            return Err("unsupported initial route set");
        }
        self.routes.retain(|r| r.expires > now);
        if self.routes.len() >= MAX_ROUTES {
            return Err("route capacity");
        }
        let mut bytes = [0u8; 16];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| "route entropy unavailable")?;
        let mut token = String::from("r");
        for byte in bytes {
            use std::fmt::Write;
            write!(&mut token, "{byte:02x}").map_err(|_| "route entropy unavailable")?;
        }
        if self.routes.iter().any(|r| r.alias == token) {
            return Err("route entropy collision");
        }
        self.routes.try_reserve(1).map_err(|_| "route capacity")?;
        self.routes.push(Route {
            reservation,
            alias: token,
            call_id: f.call_id.into(),
            from_tag: f.from_tag.ok_or("missing route tag")?.into(),
            source,
            destination: None,
            native: None,
            core: String::new(),
            face: String::new(),
            tags: Vec::new(),
            expires: now.saturating_add(INITIAL_TTL),
        });
        Ok(())
    }
    pub fn retire(&mut self, reservation: u64) {
        self.routes
            .retain(|r| r.reservation != reservation || !r.tags.is_empty());
    }
    pub fn outbound(
        &mut self,
        egress: Egress<'_>,
        message: &Message,
    ) -> Result<Message, &'static str> {
        let Egress {
            reservation,
            native,
            peer,
            core,
            face,
            now,
        } = egress;
        let Some(route) = self
            .routes
            .iter_mut()
            .find(|r| r.reservation == reservation && r.expires > now)
        else {
            return Ok(message.clone());
        };
        if route.native.is_some_and(|x| x != native)
            || !route.core.is_empty() && (route.core != core || route.face != face)
        {
            return Err("route owner changed");
        }
        route.native = Some(native);
        route.core = core.into();
        route.face = face.into();
        if matches!(message.start_line(), StartLine::Request { method, .. } if method == "INVITE") {
            if route.destination.is_some_and(|x| x != peer) {
                return Err("route peer changed");
            }
            route.destination = Some(peer);
        }
        if message.header_values("record-route").next().is_none() {
            return Ok(message.clone());
        }
        let visible = if matches!(peer, Endpoint::Udp(_)) {
            core
        } else {
            face
        };
        let expected = format!("<{visible}>");
        let replacement = alias(visible, &route.alias)?;
        let out = rewrite(message, "record-route", &expected, &replacement)?;
        if let StartLine::Response { status, .. } = message.start_line()
            && (101..=299).contains(status)
        {
            let fields = message
                .transaction_fields()
                .map_err(|_| "invalid route response")?;
            if fields.call_id != route.call_id || fields.from_tag != Some(route.from_tag.as_str()) {
                return Err("route response mismatch");
            }
            if let Some(tag) = fields.to_tag {
                let confirmed = *status >= 200;
                if let Some(existing) = route.tags.iter_mut().find(|existing| existing.value == tag)
                {
                    existing.confirmed |= confirmed;
                } else {
                    if route.tags.len() >= MAX_TAGS {
                        if confirmed {
                            let position = route
                                .tags
                                .iter()
                                .position(|existing| !existing.confirmed)
                                .ok_or("route fork capacity")?;
                            route.tags.remove(position);
                        } else {
                            return Err("route fork capacity");
                        }
                    }
                    route.tags.push(Tag {
                        value: tag.into(),
                        confirmed,
                    });
                }
                route.expires = now.saturating_add(if *status < 200 {
                    INITIAL_TTL
                } else {
                    DIALOG_TTL
                });
            }
        }
        Ok(out)
    }
    pub fn response(
        &self,
        reservation: u64,
        source: Endpoint,
        message: &Message,
        now: u64,
    ) -> Result<Message, &'static str> {
        if message.header_values("record-route").next().is_none() {
            return Ok(message.clone());
        }
        let Some(route) = self
            .routes
            .iter()
            .find(|r| r.reservation == reservation && r.expires > now)
        else {
            return Err("unmatched private route");
        };
        if route.destination != Some(source) {
            return Err("route response peer mismatch");
        }
        let fields = message
            .transaction_fields()
            .map_err(|_| "invalid route response")?;
        let final_response = matches!(
            message.start_line(),
            StartLine::Response {
                status: 200..=299,
                ..
            }
        );
        if fields.call_id != route.call_id
            || fields.from_tag != Some(route.from_tag.as_str())
            || fields.to_tag.is_some_and(|tag| {
                tag.len() > 128
                    || (!route.tags.iter().any(|existing| existing.value == tag)
                        && route.tags.len() >= MAX_TAGS
                        && (!final_response
                            || route.tags.iter().all(|existing| existing.confirmed)))
            })
        {
            return Err("invalid route identity");
        }
        let visible = if matches!(source, Endpoint::Udp(_)) {
            &route.core
        } else {
            &route.face
        };
        rewrite(
            message,
            "record-route",
            &alias(visible, &route.alias)?,
            &format!("<{visible}>"),
        )
    }
    pub fn request(
        &self,
        source: Endpoint,
        message: &Message,
        now: u64,
    ) -> Result<Message, &'static str> {
        let StartLine::Request { method, .. } = message.start_line() else {
            return Ok(message.clone());
        };
        let f = message
            .transaction_fields()
            .map_err(|_| "invalid route request")?;
        if f.to_tag.is_none()
            || method == "CANCEL"
            || message.header_values("route").next().is_none()
        {
            return Ok(message.clone());
        }
        let mut matches = self.routes.iter().filter(|r| {
            r.expires > now
                && (r.source == source || r.destination == Some(source))
                && r.call_id == f.call_id
                && ((f.from_tag == Some(r.from_tag.as_str())
                    && f.to_tag
                        .is_some_and(|tag| r.tags.iter().any(|t| t.value == tag)))
                    || (f.to_tag == Some(r.from_tag.as_str())
                        && f.from_tag
                            .is_some_and(|tag| r.tags.iter().any(|t| t.value == tag))))
        });
        let route = matches.next().ok_or("unmatched private route")?;
        if matches.next().is_some() {
            return Err("ambiguous private route");
        }
        let visible = if matches!(source, Endpoint::Udp(_)) {
            &route.core
        } else {
            &route.face
        };
        rewrite(
            message,
            "route",
            &alias(visible, &route.alias)?,
            &format!("<{visible}>"),
        )
    }
    pub fn reap(
        &mut self,
        now: u64,
        reserved: impl Fn(u64) -> bool,
        live: impl Fn((NonZeroU64, Direction, TransactionId)) -> bool,
    ) {
        self.routes.retain(|route| {
            route.expires > now && (reserved(route.reservation) || route.native.is_some_and(&live))
        });
    }
    pub fn disconnect(&mut self, flow: NonZeroU64) {
        self.routes.retain(|r| {
            ![Some(r.source), r.destination]
                .into_iter()
                .flatten()
                .any(|ep| ep.flow().is_some_and(|id| id.get() == flow.get()))
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_transaction::flow::{FlowId, ReliableTransport};
    fn parse(s: &str) -> Message {
        Message::parse_datagram(s.as_bytes(), &ParseLimits::default()).unwrap()
    }
    fn invite() -> Message {
        parse(
            "INVITE sip:b@lab.invalid SIP/2.0\r\nVia: SIP/2.0/WS browser.invalid;branch=z9hG4bK-in\r\nFrom: <sip:a@lab.invalid>;tag=caller\r\nTo: <sip:b@lab.invalid>\r\nCall-ID: test-route\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
        )
    }
    fn source(id: u64) -> Endpoint {
        Endpoint::Reliable {
            peer: "127.0.0.1:8080".parse().unwrap(),
            transport: ReliableTransport::Ws,
            id: FlowId::new(id).unwrap(),
        }
    }
    #[test]
    fn reap_reclaims_dead_dialogs_but_preserves_reservations_and_live_forks() {
        let mut routes = Routes::new();
        let native = |id| {
            (
                NonZeroU64::new(id).unwrap(),
                Direction::WsToPbx,
                TransactionId(id),
            )
        };
        for id in 1..=MAX_ROUTES as u64 {
            routes.stage(id, source(1), &invite(), 0).unwrap();
            let route = routes.routes.last_mut().unwrap();
            route.native = Some(native(id));
            route.tags.push(Tag {
                value: "early".into(),
                confirmed: false,
            });
            route.tags.push(Tag {
                value: "confirmed".into(),
                confirmed: true,
            });
            route.expires = DIALOG_TTL;
        }
        assert_eq!(
            routes.stage(9999, source(1), &invite(), 1),
            Err("route capacity")
        );
        // Reservation 1 is still in flight; the original transaction of 2 has
        // expired, but one of its forked dialogs still owns the route.
        routes.reap(32_100, |id| id == 1, |key| key == native(2));
        assert_eq!(routes.routes.len(), 2);
        assert_eq!(routes.routes[1].tags.len(), 2);
        routes.stage(9999, source(1), &invite(), 32_100).unwrap();
        routes.reap(32_101, |id| id == 9999, |_| false);
        assert_eq!(routes.routes.len(), 1);
        assert_eq!(routes.routes[0].reservation, 9999);
        routes.reap(32_100 + INITIAL_TTL, |_| true, |_| true);
        assert!(routes.routes.is_empty());
    }
    #[test]
    fn route_alias_is_flow_peer_tag_and_expiry_bound() {
        let mut routes = Routes::new();
        let original = invite();
        let ws = source(1);
        let pbx = Endpoint::Udp("127.0.0.1:5060".parse().unwrap());
        let core = "sip:127.0.0.1:5062;lr";
        let face = "sip:127.0.0.1:8080;transport=ws;lr";
        routes.stage(1, ws, &original, 10).unwrap();
        let request = parse(&String::from_utf8(original.serialize()).unwrap().replace(
            "Max-Forwards:",
            &format!("Record-Route: <{core}>\r\nMax-Forwards:"),
        ));
        let native = (
            NonZeroU64::new(1).unwrap(),
            Direction::WsToPbx,
            TransactionId(1),
        );
        let outward = routes
            .outbound(
                Egress {
                    reservation: 1,
                    native,
                    peer: pbx,
                    core,
                    face,
                    now: 11,
                },
                &request,
            )
            .unwrap();
        let hidden = outward.header_values("record-route").next().unwrap();
        assert!(hidden.starts_with("<sip:r"));
        let response = parse(&format!(
            "SIP/2.0 200 OK\r\nVia: SIP/2.0/WS browser.invalid;branch=z9hG4bK-in\r\nFrom: <sip:a@lab.invalid>;tag=caller\r\nTo: <sip:b@lab.invalid>;tag=callee\r\nCall-ID: test-route\r\nCSeq: 1 INVITE\r\nRecord-Route: {hidden}\r\nContent-Length: 0\r\n\r\n"
        ));
        let restored = routes.response(1, pbx, &response, 12).unwrap();
        assert_eq!(
            restored.header_values("record-route").next(),
            Some(format!("<{core}>").as_str())
        );
        let browser = parse(
            &String::from_utf8(restored.serialize())
                .unwrap()
                .replace(&format!("<{core}>"), &format!("<{face}>")),
        );
        let visible = routes
            .outbound(
                Egress {
                    reservation: 1,
                    native,
                    peer: ws,
                    core,
                    face,
                    now: 13,
                },
                &browser,
            )
            .unwrap();
        let alias = visible.header_values("record-route").next().unwrap();
        let in_dialog = parse(&format!(
            "BYE sip:b@lab.invalid SIP/2.0\r\nVia: SIP/2.0/WS browser.invalid;branch=z9hG4bK-bye\r\nFrom: <sip:a@lab.invalid>;tag=caller\r\nTo: <sip:b@lab.invalid>;tag=callee\r\nCall-ID: test-route\r\nCSeq: 2 BYE\r\nRoute: {alias}\r\nContent-Length: 0\r\n\r\n"
        ));
        assert_eq!(
            routes
                .request(ws, &in_dialog, 14)
                .unwrap()
                .header_values("route")
                .next(),
            Some(format!("<{face}>").as_str())
        );
        assert!(routes.request(source(2), &in_dialog, 14).is_err());
        let forged = parse(
            &String::from_utf8(in_dialog.serialize())
                .unwrap()
                .replace(";tag=callee", ";tag=other"),
        );
        assert!(routes.request(ws, &forged, 14).is_err());
        let second = parse(
            &String::from_utf8(browser.serialize())
                .unwrap()
                .replace(";tag=callee", ";tag=other"),
        );
        routes
            .outbound(
                Egress {
                    reservation: 1,
                    native,
                    peer: ws,
                    core,
                    face,
                    now: 14,
                },
                &second,
            )
            .unwrap();
        assert!(routes.request(ws, &forged, 15).is_ok());
        // The INVITE transaction can have expired while either fork remains live.
        routes.reap(32_100, |_| false, |owner| owner == native);
        assert!(routes.request(ws, &in_dialog, 32_100).is_ok());
        assert!(routes.request(ws, &forged, 32_100).is_ok());
        let changed = parse(
            &String::from_utf8(in_dialog.serialize())
                .unwrap()
                .replace("sip:r", "sip:x"),
        );
        assert!(routes.request(ws, &changed, 14).is_err());
        assert!(routes.request(ws, &in_dialog, 3_600_015).is_err());
        routes.disconnect(NonZeroU64::new(1).unwrap());
        assert!(routes.request(ws, &in_dialog, 14).is_err());
    }
    #[test]
    fn final_dialog_displaces_provisional_at_fork_limit() {
        let ws = source(1);
        let pbx = Endpoint::Udp("127.0.0.1:5060".parse().unwrap());
        let core = "sip:127.0.0.1:5062;lr";
        let face = "sip:127.0.0.1:8080;transport=ws;lr";
        let native = (
            NonZeroU64::new(1).unwrap(),
            Direction::WsToPbx,
            TransactionId(1),
        );
        let mut routes = Routes::new();
        routes.stage(1, ws, &invite(), 0).unwrap();
        let request = parse(&String::from_utf8(invite().serialize()).unwrap().replace(
            "Max-Forwards:",
            &format!("Record-Route: <{core}>\r\nMax-Forwards:"),
        ));
        let forwarded = routes
            .outbound(
                Egress {
                    reservation: 1,
                    native,
                    peer: pbx,
                    core,
                    face,
                    now: 1,
                },
                &request,
            )
            .unwrap();
        let hidden = forwarded.header_values("record-route").next().unwrap();
        let response = |status, tag: &str, route: &str| {
            parse(&format!(
                "SIP/2.0 {status} OK\r\nVia: SIP/2.0/WS browser.invalid;branch=z9hG4bK-in\r\nFrom: <sip:a@lab.invalid>;tag=caller\r\nTo: <sip:b@lab.invalid>;tag={tag}\r\nCall-ID: test-route\r\nCSeq: 1 INVITE\r\nRecord-Route: {route}\r\nContent-Length: 0\r\n\r\n"
            ))
        };
        for n in 0..MAX_TAGS {
            let early = response(180, &format!("early{n}"), &format!("<{face}>"));
            routes
                .outbound(
                    Egress {
                        reservation: 1,
                        native,
                        peer: ws,
                        core,
                        face,
                        now: 2,
                    },
                    &early,
                )
                .unwrap();
        }
        let final_in = response(200, "confirmed", hidden);
        assert!(routes.response(1, pbx, &final_in, 3).is_ok());
        let final_out = response(200, "confirmed", &format!("<{face}>"));
        routes
            .outbound(
                Egress {
                    reservation: 1,
                    native,
                    peer: ws,
                    core,
                    face,
                    now: 3,
                },
                &final_out,
            )
            .unwrap();
        assert_eq!(routes.routes[0].tags.len(), MAX_TAGS);
        assert!(
            routes.routes[0]
                .tags
                .iter()
                .any(|tag| tag.value == "confirmed" && tag.confirmed)
        );
    }
    #[test]
    fn initial_multihop_route_is_rejected() {
        let raw = String::from_utf8(invite().serialize()).unwrap().replace(
            "Max-Forwards:",
            "Record-Route: <sip:hop1.invalid;lr>, <sip:hop2.invalid;lr>\r\nMax-Forwards:",
        );
        assert!(Routes::new().stage(1, source(1), &parse(&raw), 0).is_err());
    }
}
