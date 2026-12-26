use ksip_sip::{Message, ParseLimits, StartLine};
use ksip_transaction::{
    Action, Config, Engine, RouteDecision,
    flow::{Endpoint, FlowId, ReliableTransport, Send},
};
use std::net::SocketAddr;

const BODY: &[u8] = b"\0\xff\x10\r\n";
const TCP_PORT: u16 = 15060;
const TLS_PORT: u16 = 15061;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Udp,
    Tcp,
    Tls,
}

impl Transport {
    fn via(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
            Self::Tls => "TLS",
        }
    }

    fn endpoint(self, peer: SocketAddr, id: u64) -> Endpoint {
        match self {
            Self::Udp => Endpoint::Udp(peer),
            Self::Tcp | Self::Tls => Endpoint::Reliable {
                peer,
                transport: if self == Self::Tcp {
                    ReliableTransport::Tcp
                } else {
                    ReliableTransport::Tls
                },
                id: FlowId::new(id).unwrap(),
            },
        }
    }

    fn route(self, host: &str) -> String {
        match self {
            Self::Udp => format!("<sip:{host}:5060;transport=udp;lr>"),
            Self::Tcp => format!("<sip:{host}:{TCP_PORT};transport=tcp;lr>"),
            Self::Tls => format!("<sips:{host}:{TLS_PORT};transport=tcp;lr>"),
        }
    }
}

fn parsed(bytes: &[u8]) -> Message {
    Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
}

fn payload_message(headers: String) -> Message {
    let mut bytes = headers.into_bytes();
    bytes.extend_from_slice(BODY);
    parsed(&bytes)
}

fn route_headers(routes: &[String], comma: bool) -> String {
    if routes.is_empty() {
        String::new()
    } else if comma {
        format!("Route: {}\r\n", routes.join(", "))
    } else {
        routes.iter().map(|r| format!("Route: {r}\r\n")).collect()
    }
}

fn success(request: &Message, invite: bool) -> Message {
    let mut wire = String::from_utf8(request.local_response(200, "OK").unwrap()).unwrap();
    let mut extra = String::new();
    if invite {
        for route in request.header_values("record-route") {
            extra.push_str(&format!("Record-Route: {route}\r\n"));
        }
        extra.push_str("Contact: <sip:100@asterisk-a.invalid>\r\n");
    }
    wire = wire.replace("Content-Length:", &format!("{extra}Content-Length:"));
    parsed(wire.as_bytes())
}

struct Call {
    engine: Engine,
    caller: Endpoint,
    backend: Endpoint,
    ingress: Transport,
    egress: Transport,
    host: &'static str,
}

impl Call {
    fn new(ingress: Transport, egress: Transport, ipv6: bool, configured: bool) -> Self {
        let host = if ipv6 { "[::1]" } else { "127.0.0.1" };
        let caller = ingress.endpoint(format!("{host}:5061").parse().unwrap(), 11);
        let backend = egress.endpoint(format!("{host}:5070").parse().unwrap(), 12);
        let mut engine = Engine::new(Config {
            advertised: format!("{host}:5060").parse().unwrap(),
            trusted_ingress: caller.peer(),
            upstream: backend.peer(),
            alternate: None,
            domain: "sip.lab.invalid".into(),
            target_domain: "asterisk-a.invalid".into(),
            max_transactions: 16,
        });
        if configured {
            assert!(engine.configure_stream_routes(TCP_PORT, TLS_PORT));
        }
        for endpoint in [caller, backend] {
            if endpoint.flow().is_some() {
                assert!(engine.bind_reliable_endpoint(endpoint));
            }
        }
        Self {
            engine,
            caller,
            backend,
            ingress,
            egress,
            host,
        }
    }

    fn invite(&self) -> Message {
        payload_message(format!(
            "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/{} client.invalid:5061;branch=z9hG4bK-stream-routes\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: stream-routes\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nX-Opaque: first;unchanged=YES\r\nx-opaque: second, opaque\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            self.ingress.via(),
            BODY.len()
        ))
    }

    fn begin(&mut self) -> Message {
        let outcome = self.engine.receive_endpoint(self.invite(), self.caller, 0);
        let routes: Vec<_> = outcome
            .actions
            .iter()
            .filter_map(|action| match action {
                Action::Route { id, revision, .. } => Some((*id, *revision)),
                _ => None,
            })
            .collect();
        assert_eq!(
            routes.len(),
            1,
            "initial INVITE must enter policy exactly once"
        );
        let actions = self.engine.complete_route(
            routes[0].0,
            routes[0].1,
            RouteDecision::Relay {
                uri: "sip:100@asterisk-a.invalid".into(),
            },
            1,
        );
        self.forwarded(&actions, self.backend)
    }

    fn forwarded(&self, actions: &[Action], expected: Endpoint) -> Message {
        assert_eq!(
            actions.len(),
            1,
            "native routing must not re-enter policy: {actions:?}"
        );
        let Action::Send { peer, bytes } = &actions[0] else {
            panic!("expected native send, got {:?}", actions[0]);
        };
        assert_eq!(*peer, expected.peer());
        match self.engine.resolve_send(*peer, bytes.clone()) {
            Send::Datagram {
                peer,
                bytes: resolved,
            } => {
                assert_eq!(expected, Endpoint::Udp(peer));
                assert_eq!(resolved, *bytes);
            }
            Send::Reliable {
                endpoint,
                bytes: resolved,
            } => {
                assert_eq!(endpoint, expected);
                assert_eq!(resolved, *bytes);
            }
        }
        parsed(bytes)
    }

    fn dialog_request(&self, method: &str, reverse: bool, cseq: u64, routes: &str) -> Message {
        let (transport, target, from, to) = if reverse {
            (
                self.egress,
                "sip:a@client.invalid",
                "<sip:100@sip.lab.invalid>;tag=callee",
                "<sip:a@client.invalid>;tag=caller",
            )
        } else {
            (
                self.ingress,
                "sip:100@asterisk-a.invalid",
                "<sip:a@client.invalid>;tag=caller",
                "<sip:100@sip.lab.invalid>;tag=callee",
            )
        };
        payload_message(format!(
            "{method} {target} SIP/2.0\r\nVia: SIP/2.0/{} client.invalid:5061;branch=z9hG4bK-stream-{method}-{cseq}\r\nFrom: {from}\r\nTo: {to}\r\nCall-ID: stream-routes\r\nCSeq: {cseq} {method}\r\n{routes}Max-Forwards: 70\r\nX-Opaque: first;unchanged=YES\r\nx-opaque: second, opaque\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            transport.via(),
            BODY.len()
        ))
    }
}

fn assert_payload(message: &Message) {
    assert_eq!(message.body(), BODY);
    assert_eq!(
        message.header_values("x-opaque").collect::<Vec<_>>(),
        ["first;unchanged=YES", "second, opaque"]
    );
    assert_eq!(
        message.header_values("content-type").collect::<Vec<_>>(),
        ["application/octet-stream"]
    );
    assert_eq!(
        message.header_values("content-length").collect::<Vec<_>>(),
        ["5"]
    );
    assert_eq!(message.max_forwards().unwrap(), Some(69));
    assert!(message.serialize().ends_with(BODY));
}

fn set_callee_tag(message: &Message) -> Message {
    let fields = message.transaction_fields().unwrap();
    let old_tag = fields.to_tag.unwrap();
    parsed(
        String::from_utf8(message.serialize())
            .unwrap()
            .replace(&format!(";tag={old_tag}"), ";tag=callee")
            .as_bytes(),
    )
}

#[test]
fn stream_route_configuration_is_atomic_once_and_before_live_state() {
    let mut call = Call::new(Transport::Tcp, Transport::Tls, false, false);
    assert!(!call.engine.configure_stream_routes(0, TLS_PORT));
    assert!(!call.engine.configure_stream_routes(TCP_PORT, 0));
    assert!(call.engine.configure_stream_routes(TCP_PORT, TLS_PORT));
    assert!(
        !call
            .engine
            .configure_stream_routes(TCP_PORT + 10, TLS_PORT + 10)
    );
    let request = call.begin();
    assert_eq!(
        request.header_values("record-route").collect::<Vec<_>>(),
        [call.egress.route(call.host), call.ingress.route(call.host)]
    );
    assert!(
        !call
            .engine
            .configure_stream_routes(TCP_PORT + 20, TLS_PORT + 20)
    );

    let mut live = Call::new(Transport::Udp, Transport::Udp, false, false);
    let outcome = live.engine.receive_endpoint(live.invite(), live.caller, 0);
    assert!(
        outcome
            .actions
            .iter()
            .any(|a| matches!(a, Action::Route { .. }))
    );
    assert!(!live.engine.configure_stream_routes(TCP_PORT, TLS_PORT));
}

#[test]
fn legacy_udp_record_route_is_unchanged_without_stream_configuration() {
    let mut call = Call::new(Transport::Udp, Transport::Udp, false, false);
    let invite = call.begin();
    assert_eq!(
        invite.header_values("record-route").collect::<Vec<_>>(),
        ["<sip:127.0.0.1:5060;lr>"]
    );
    assert_payload(&invite);
}

#[test]
fn rfc5658_routes_cover_transport_pairs_and_ipv6_with_native_ack_and_reverse_bye() {
    for ipv6 in [false, true] {
        for ingress in [Transport::Udp, Transport::Tcp, Transport::Tls] {
            for egress in [Transport::Udp, Transport::Tcp, Transport::Tls] {
                for comma in [false, true] {
                    let mut call = Call::new(ingress, egress, ipv6, true);
                    let invite = call.begin();
                    let expected = if ingress == Transport::Udp && egress == Transport::Udp {
                        vec![format!("<sip:{}:5060;lr>", call.host)]
                    } else if ingress == egress {
                        vec![egress.route(call.host)]
                    } else {
                        vec![egress.route(call.host), ingress.route(call.host)]
                    };
                    let routes = invite
                        .header_values("record-route")
                        .map(str::to_owned)
                        .collect::<Vec<_>>();
                    assert_eq!(routes, expected, "{ingress:?}->{egress:?}, IPv6={ipv6}");
                    assert_payload(&invite);
                    let response = set_callee_tag(&success(&invite, true));
                    let outcome = call.engine.receive_endpoint(response, call.backend, 2);
                    let response = call.forwarded(&outcome.actions, call.caller);
                    assert_eq!(
                        response.header_values("record-route").collect::<Vec<_>>(),
                        expected
                    );
                    let forward_routes = routes.iter().rev().cloned().collect::<Vec<_>>();
                    let ack = call.dialog_request(
                        "ACK",
                        false,
                        1,
                        &route_headers(&forward_routes, comma),
                    );
                    let outcome = call.engine.receive_endpoint(ack, call.caller, 3);
                    let forwarded = call.forwarded(&outcome.actions, call.backend);
                    assert!(
                        matches!(forwarded.start_line(), StartLine::Request { method, uri } if method == "ACK" && uri == "sip:100@asterisk-a.invalid")
                    );
                    assert_eq!(
                        forwarded.transaction_fields().unwrap().via.transport,
                        egress.via()
                    );
                    assert!(forwarded.header_values("route").next().is_none());
                    assert_payload(&forwarded);

                    let bye = call.dialog_request("BYE", true, 2, &route_headers(&routes, comma));
                    let outcome = call.engine.receive_endpoint(bye, call.backend, 4);
                    let forwarded = call.forwarded(&outcome.actions, call.caller);
                    assert!(
                        matches!(forwarded.start_line(), StartLine::Request { method, uri } if method == "BYE" && uri == "sip:a@client.invalid")
                    );
                    assert_eq!(
                        forwarded.transaction_fields().unwrap().via.transport,
                        ingress.via()
                    );
                    assert!(forwarded.header_values("route").next().is_none());
                    assert_payload(&forwarded);
                    let outcome =
                        call.engine
                            .receive_endpoint(success(&forwarded, false), call.caller, 5);
                    call.forwarded(&outcome.actions, call.backend);
                    assert_eq!(call.engine.quiescence_snapshot().dialogs, 0);
                }
            }
        }
    }
}

#[test]
fn invalid_route_sequences_are_silent_and_cannot_advance_or_terminate_dialogs() {
    let mut call = Call::new(Transport::Tcp, Transport::Tls, false, true);
    let invite = call.begin();
    let outcome =
        call.engine
            .receive_endpoint(set_callee_tag(&success(&invite, true)), call.backend, 2);
    call.forwarded(&outcome.actions, call.caller);
    let sent = vec![call.egress.route(call.host), call.ingress.route(call.host)];
    for (method, reverse) in [("ACK", false), ("BYE", false), ("BYE", true)] {
        let ordered = if reverse {
            sent.clone()
        } else {
            sent.iter().rev().cloned().collect::<Vec<_>>()
        };
        let foreign = "<sip:foreign.invalid:5060;transport=tcp;lr>".to_owned();
        let cases = [
            String::new(),
            route_headers(&ordered[..1], false),
            route_headers(&ordered[1..], false),
            route_headers(&[ordered[1].clone(), ordered[0].clone()], false),
            route_headers(&[ordered[0].clone(), ordered[0].clone()], true),
            route_headers(
                &[ordered[0].clone(), ordered[1].clone(), foreign.clone()],
                false,
            ),
            route_headers(&[foreign.clone(), ordered[1].clone()], false),
            route_headers(&[ordered[0].clone(), foreign], true),
            route_headers(&ordered, true).replace("sips:", "sip:"),
            route_headers(&ordered, false).replace(":15061;", ":15062;"),
            route_headers(&ordered, false).replace(";transport=tcp", ";transport=udp"),
            route_headers(&ordered, false).replace(";lr>", ">"),
            format!(
                "Route: {}\r\nRoute: {}, <sip:foreign.invalid;lr>\r\n",
                ordered[0], ordered[1]
            ),
        ];
        let endpoint = if reverse { call.backend } else { call.caller };
        let before = call.engine.quiescence_snapshot();
        for (index, headers) in cases.iter().enumerate() {
            let cseq = if method == "ACK" { 1 } else { 999 };
            let invalid = call.dialog_request(method, reverse, cseq, headers);
            let outcome = call.engine.receive_endpoint(invalid, endpoint, 3);
            assert!(
                outcome.actions.is_empty(),
                "{method} reverse={reverse} case={index}: {:?}",
                outcome.actions
            );
            assert_eq!(call.engine.quiescence_snapshot(), before);
        }
    }
    let ordered = sent.iter().rev().cloned().collect::<Vec<_>>();
    let ack = call.dialog_request("ACK", false, 1, &route_headers(&ordered, true));
    let outcome = call.engine.receive_endpoint(ack, call.caller, 4);
    let ack = call.forwarded(&outcome.actions, call.backend);
    assert!(ack.header_values("route").next().is_none());
    let bye = call.dialog_request("BYE", false, 2, &route_headers(&ordered, false));
    let outcome = call.engine.receive_endpoint(bye, call.caller, 5);
    let bye = call.forwarded(&outcome.actions, call.backend);
    assert!(bye.header_values("route").next().is_none());
    let outcome = call
        .engine
        .receive_endpoint(success(&bye, false), call.backend, 6);
    call.forwarded(&outcome.actions, call.caller);
    assert_eq!(call.engine.quiescence_snapshot().dialogs, 0);
}

#[test]
fn routes_do_not_authorize_replacement_flows_or_transport_downgrades() {
    let mut call = Call::new(Transport::Tcp, Transport::Tls, false, true);
    let invite = call.begin();
    let outcome =
        call.engine
            .receive_endpoint(set_callee_tag(&success(&invite, true)), call.backend, 2);
    call.forwarded(&outcome.actions, call.caller);
    let sent = vec![call.egress.route(call.host), call.ingress.route(call.host)];
    for (method, reverse) in [("ACK", false), ("BYE", false), ("BYE", true)] {
        let real = if reverse { call.backend } else { call.caller };
        let ordered = if reverse {
            sent.clone()
        } else {
            sent.iter().rev().cloned().collect::<Vec<_>>()
        };
        let request = call.dialog_request(
            method,
            reverse,
            if method == "ACK" { 1 } else { 999 },
            &route_headers(&ordered, true),
        );
        let before = call.engine.quiescence_snapshot();
        let real_transport = if reverse {
            Transport::Tls
        } else {
            Transport::Tcp
        };
        let wrong_transport = if reverse {
            Transport::Tcp
        } else {
            Transport::Tls
        };
        for impostor in [
            real_transport.endpoint(real.peer(), 999),
            wrong_transport.endpoint(real.peer(), real.flow().unwrap().get()),
            Endpoint::Udp(real.peer()),
        ] {
            let via = match impostor {
                Endpoint::Udp(_) => "UDP",
                Endpoint::Reliable {
                    transport: ReliableTransport::Tcp,
                    ..
                } => "TCP",
                _ => "TLS",
            };
            let bytes = request.serialize();
            let header_end = bytes.windows(4).position(|p| p == b"\r\n\r\n").unwrap() + 4;
            let headers = String::from_utf8(bytes[..header_end].to_vec())
                .unwrap()
                .replace(
                    &format!("SIP/2.0/{} ", real_transport.via()),
                    &format!("SIP/2.0/{via} "),
                );
            let mut bytes = headers.into_bytes();
            bytes.extend_from_slice(request.body());
            let outcome = call.engine.receive_endpoint(parsed(&bytes), impostor, 3);
            assert!(
                outcome.actions.is_empty(),
                "forged {impostor:?} produced {:?}",
                outcome.actions
            );
            assert_eq!(call.engine.quiescence_snapshot(), before);
            assert!(call.engine.references_endpoint(real));
        }
    }
    let routes = sent.iter().rev().cloned().collect::<Vec<_>>();
    let ack = call.dialog_request("ACK", false, 1, &route_headers(&routes, false));
    let outcome = call.engine.receive_endpoint(ack, call.caller, 4);
    call.forwarded(&outcome.actions, call.backend);
    let bye = call.dialog_request("BYE", true, 2, &route_headers(&sent, true));
    let outcome = call.engine.receive_endpoint(bye, call.backend, 5);
    call.forwarded(&outcome.actions, call.caller);
}
