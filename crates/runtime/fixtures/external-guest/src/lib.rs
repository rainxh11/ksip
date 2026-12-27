//! Synthetic ABI conformance fixture, compiled only for the isolated lab.
wit_bindgen::generate!({ path: "../../../../wit", world: "router" });
use ksip::routing::types::{Reply, Target};
use wasip2::{
    http::{
        outgoing_handler,
        types::{Fields, OutgoingRequest, Scheme},
    },
    sockets::{
        instance_network::instance_network,
        ip_name_lookup::resolve_addresses,
        network::{IpAddress, IpAddressFamily, IpSocketAddress, Ipv4SocketAddress},
        tcp::ShutdownType,
        tcp_create_socket::create_tcp_socket,
    },
};

fn get(authority: &str, path: &str) -> Option<(u16, Vec<u8>)> {
    let request = OutgoingRequest::new(Fields::new());
    let scheme = if authority.ends_with(":8443") {
        Scheme::Https
    } else {
        Scheme::Http
    };
    request.set_scheme(Some(&scheme)).ok()?;
    request.set_authority(Some(authority)).ok()?;
    request.set_path_with_query(Some(path)).ok()?;
    let future = outgoing_handler::handle(request, None).ok()?;
    future.subscribe().block();
    let response = future.get()?.ok()?.ok()?;
    let status = response.status();
    let body = response.consume().ok()?;
    let stream = body.stream().ok()?;
    let mut bytes = vec![];
    while let Ok(chunk) = stream.blocking_read(4096) {
        if bytes.len() + chunk.len() > 65536 {
            return None;
        }
        bytes.extend(chunk);
    }
    Some((status, bytes))
}

fn exchange(
    host: &str,
    port: u16,
    action: impl FnOnce(&wasip2::io::streams::InputStream, &wasip2::io::streams::OutputStream),
) {
    let net = instance_network();
    assert!(resolve_addresses(&net, "denied.internal").is_err());
    let names = resolve_addresses(&net, host).unwrap();
    let Some(IpAddress::Ipv4(address)) = names.resolve_next_address().unwrap() else {
        panic!()
    };
    assert!(names.resolve_next_address().unwrap().is_none());
    let socket = create_tcp_socket(IpAddressFamily::Ipv4).unwrap();
    socket
        .start_connect(
            &net,
            IpSocketAddress::Ipv4(Ipv4SocketAddress { address, port }),
        )
        .unwrap();
    socket.subscribe().block();
    let (input, output) = socket.finish_connect().unwrap();
    action(&input, &output);
    socket.shutdown(ShutdownType::Both).unwrap();
}

fn denied() {
    let net = instance_network();
    for (address, port) in [
        ((172, 29, 77, 13), 8080),
        ((172, 29, 77, 10), 8080),
        ((127, 0, 0, 1), 9000),
        ((169, 254, 169, 254), 80),
    ] {
        let socket = create_tcp_socket(IpAddressFamily::Ipv4).unwrap();
        assert!(
            socket
                .start_connect(
                    &net,
                    IpSocketAddress::Ipv4(Ipv4SocketAddress { address, port })
                )
                .is_err()
        );
    }
    assert!(create_tcp_socket(IpAddressFamily::Ipv6).is_err());
    assert!(get("denied.internal:8080", "/allow").is_none());
    assert!(get("billing.internal:8080", "/allow?admin=true").is_none());
}

#[cfg(feature = "database")]
mod database;
#[cfg(feature = "managed")]
mod managed;
struct Fixture;
impl Guest for Fixture {
    fn initialize(_: Initialization) -> Result<(), HostError> {
        Ok(())
    }

    fn on_request(ctx: &Context) -> Result<Decision, HostError> {
        let metadata = ctx.request_metadata()?;
        assert_eq!(metadata.method, "INVITE");
        let user = metadata
            .request_uri
            .strip_prefix("sip:")
            .unwrap()
            .split('@')
            .next()
            .unwrap();
        let origin = "billing.internal:8080";
        let allowed = match user {
            #[cfg(feature = "managed")]
            "104" | "106" | "165" => {
                use ksip::routing::types::{HttpOperation, Suspension};
                return Ok(Decision::Suspend(Suspension {
                    operation: HttpOperation {
                        service: "billing".into(),
                        method: "GET".into(),
                        path: if user == "104" {
                            "/authenticated"
                        } else {
                            "/slow"
                        }
                        .into(),
                        headers: vec![],
                        body: vec![],
                        timeout_ms: 1000,
                    },
                    continuation: vec![1, user.parse().unwrap()],
                }));
            }
            #[cfg(feature = "managed")]
            "160" => {
                assert!(managed::check("105"));
                return Ok(marker());
            }
            #[cfg(feature = "candidate")]
            "161" => core::arch::wasm32::unreachable(),
            #[cfg(feature = "candidate")]
            "162" => {
                assert!(get(origin, "/allow").is_some());
                core::arch::wasm32::unreachable()
            }
            #[cfg(feature = "managed")]
            "103" | "105" | "130" | "131" | "132" | "133" | "134" | "135" | "136" | "137"
            | "138" | "139" | "140" | "141" | "142" | "143" | "144" | "145" | "146" | "147"
            | "148" | "154" | "155" | "156" | "157" | "158" => managed::check(user),
            #[cfg(feature = "database")]
            "120" => {
                exchange("redis.internal", 6379, database::redis);
                true
            }
            #[cfg(feature = "database")]
            "121" => {
                exchange("postgres.internal", 5432, database::postgres);
                true
            }
            "100" => get(origin, "/allow") == Some((200, b"allow".to_vec())),
            "101" => {
                let (status, data) = get(origin, "/v1/customers/blocked").unwrap();
                status == 200 && data.windows(7).any(|v| v == b"primary")
            }
            "102" => get(origin, "/slow").is_some(),
            "166" => {
                assert_eq!(
                    get("billing.internal:8443", "/allow"),
                    Some((200, b"allow".to_vec()))
                );
                false
            }
            "110" => {
                exchange("billing.internal", 9000, |i, o| {
                    let bytes = [42u8; 3072];
                    o.blocking_write_and_flush(&bytes).unwrap();
                    let mut got = vec![];
                    while got.len() < bytes.len() {
                        got.extend(i.blocking_read(411).unwrap());
                    }
                    assert_eq!(got, bytes);
                });
                true
            }
            "111" => {
                denied();
                true
            }
            "112" => get(origin, "/redirect").is_some_and(|r| r.0 == 302),
            "113" => get(origin, "/large").is_none(),
            "114" => get("billing.internal:8443", "/allow") == Some((200, b"allow".to_vec())),
            "115" => get("wrong.internal:8443", "/allow").is_none(),
            "116" => {
                assert!(get(origin, "/allow").is_some());
                core::arch::wasm32::unreachable()
            }
            "117" => core::arch::wasm32::unreachable(),
            "118" => get(origin, "/drop").is_none(),
            "119" => get(origin, "/v1/error").is_some_and(|r| r.0 == 503),
            "150" => loop {
                core::hint::spin_loop();
            },
            "151" => core::arch::wasm32::memory_grow::<0>(1024) == usize::MAX,
            "152" => {
                let handles: Vec<_> = (0..60).map(|_| instance_network()).collect();
                core::hint::black_box(handles);
                false
            }
            "153" => {
                exchange("billing.internal", 9000, |_, o| {
                    o.blocking_write_and_flush(b"probe").unwrap()
                });
                core::arch::wasm32::unreachable()
            }
            _ => false,
        };
        if allowed {
            Ok(Decision::Relay(Target {
                uri: format!("sip:{user}@upstream.invalid"),
                listener: None,
            }))
        } else {
            Ok(Decision::Respond(Reply {
                status: 403,
                reason: None,
            }))
        }
    }

    fn on_event(_ctx: &Context, _event: Event) -> Result<Decision, HostError> {
        #[cfg(feature = "managed")]
        if let Event::IoComplete(c) = _event {
            use ksip::routing::types::HttpOutcome;
            assert!(
                c.operation_id.len() == 32 && c.operation_id.bytes().all(|b| b.is_ascii_hexdigit())
            );
            assert_eq!(c.continuation[0], 1);
            let user = c.continuation[1];
            assert_eq!(
                _ctx.request_metadata()?
                    .request_uri
                    .split('@')
                    .next()
                    .unwrap(),
                format!("sip:{user}")
            );
            if user == 165 {
                assert!(
                    matches!(c.outcome,HttpOutcome::Failure(e) if e.code==ksip::routing::types::ErrorCode::Timeout)
                );
                return Ok(marker());
            }
            if matches!(c.outcome,HttpOutcome::Success(r) if r.status==200 && r.body==b"allow") {
                return Ok(Decision::Relay(Target {
                    uri: format!("sip:{user}@upstream.invalid"),
                    listener: None,
                }));
            }
            return Ok(Decision::Respond(Reply {
                status: 503,
                reason: None,
            }));
        }
        Ok(Decision::Drop)
    }
}
#[cfg(feature = "managed")]
fn marker() -> Decision {
    Decision::Respond(Reply {
        status: if cfg!(feature = "candidate") {
            486
        } else {
            480
        },
        reason: None,
    })
}
export!(Fixture);
