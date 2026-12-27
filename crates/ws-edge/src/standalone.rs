//! The fixed-upstream laboratory bridge.
use super::*;
use ntex::{
    io::{Io, Sealed},
    ws,
};
use std::{cell::Cell, rc::Rc, sync::atomic::Ordering};
use tungstenite::handshake::server::{create_response, write_response};

#[derive(Clone)]
struct State {
    tls: Arc<rustls::ServerConfig>,
    runtime: Arc<Runtime>,
    init: Arc<Initialization>,
    shutdown: Arc<AtomicBool>,
    log: Logger,
    upstream: SocketAddr,
}

pub(super) fn serve(
    ws: TcpListener,
    wss: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    runtime: Arc<Runtime>,
    init: Arc<Initialization>,
    shutdown: Arc<AtomicBool>,
    log: Logger,
) -> io::Result<()> {
    let state = State {
        tls,
        runtime,
        init,
        shutdown,
        log,
        upstream: UPSTREAM.parse().expect("fixed upstream address"),
    };
    ntex::rt::System::new("ksip-browser", ntex::rt::DefaultRuntime).block_on(listen(ws, wss, state))
}

async fn listen(ws: TcpListener, wss: TcpListener, state: State) -> io::Result<()> {
    let ws = tokio::net::TcpListener::from_std(ws)?;
    let wss = tokio::net::TcpListener::from_std(wss)?;
    let mut workers = tokio::task::JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    while !state.shutdown.load(Ordering::Relaxed) {
        tokio::select! {
            _ = tick.tick() => (),
            _ = workers.join_next(), if !workers.is_empty() => (),
            result = ws.accept() => {
                let (socket, peer) = result?;
                if workers.len() < MAX_FLOWS {
                    let state = state.clone();
                    workers.spawn_local(async move { connection(socket, peer, false, state).await });
                }
            },
            result = wss.accept() => {
                let (socket, peer) = result?;
                if workers.len() < MAX_FLOWS {
                    let state = state.clone();
                    workers.spawn_local(async move { connection(socket, peer, true, state).await });
                }
            },
        }
    }
    workers.abort_all();
    while workers.join_next().await.is_some() {}
    Ok(())
}

async fn connection(socket: tokio::net::TcpStream, peer: SocketAddr, secure: bool, state: State) {
    let local = socket.local_addr().ok();
    let upgraded = tokio::time::timeout(Duration::from_secs(3), async {
        let io = ntex::rt::from_tcp_stream(socket.into_std()?, Default::default())?;
        let io = if secure {
            ntex::server::rustls::accept(io, state.tls.clone())
                .await?
                .seal()
        } else {
            io.seal()
        };
        let request = io
            .recv(&native::Upgrade::default())
            .await
            .map_err(|_| invalid())?
            .ok_or_else(invalid)?;
        let response = create_response(&request).map_err(|_| invalid())?;
        let mut bytes = Vec::new();
        let accepted = match handshake(&request, response) {
            Ok(response) => {
                write_response(&mut bytes, &response).map_err(|_| invalid())?;
                true
            }
            Err(response) => {
                write_response(&mut bytes, &response).map_err(|_| invalid())?;
                if let Some(body) = response.body() {
                    bytes.extend_from_slice(body.as_bytes());
                }
                false
            }
        };
        io.encode_slice(&bytes)?;
        io.flush(true).await?;
        Ok::<_, io::Error>(accepted.then_some(io))
    })
    .await;
    let Ok(Ok(Some(downstream))) = upgraded else {
        return;
    };
    let cfg = match ws::WsClientConfig::new()
        .set_max_frame_size(MAX_MESSAGE)
        .set_max_message_size(MAX_MESSAGE)
        .set_validate_utf8(true)
        .set_handshake_timeout(Duration::from_secs(3))
        .set_protocols(["sip"])
    {
        Ok(cfg) => cfg,
        Err(_) => return,
    };
    let upstream_local = Rc::new(Cell::new(None));
    let local_for_connect = upstream_local.clone();
    let upstream_addr = state.upstream;
    let client = ws::WsClient::new(
        format!("ws://{}/ws", state.upstream),
        ntex::SharedCfg::new("browser-upstream").add(cfg),
    )
    .connector(ntex::service::fn_service(
        move |_: ntex::connect::Connect<ntex::url::Url>| {
            let local = local_for_connect.clone();
            async move {
                let result: io::Result<_> = async {
                    let socket = tokio::time::timeout(
                        Duration::from_secs(2),
                        tokio::net::TcpStream::connect(upstream_addr),
                    )
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream connect"))??;
                    local.set(socket.local_addr().ok());
                    ntex::rt::from_tcp_stream(socket.into_std()?, Default::default())
                }
                .await;
                result.map_err(|error| {
                    ntex::error::Error::from(ntex::connect::ConnectError::from(error))
                })
            }
        },
    ));
    let connection = match tokio::time::timeout(Duration::from_secs(3), client.connect()).await {
        Ok(Ok(connection)) => connection,
        _ => return,
    };
    if connection
        .response()
        .headers()
        .get("sec-websocket-protocol")
        .is_none_or(|v| v != "sip")
    {
        return;
    }
    let (upstream, upstream_codec, _) = connection.into_inner();
    let downstream_codec = ws::Codec::new()
        .max_size(MAX_MESSAGE)
        .max_message_size(MAX_MESSAGE)
        .validate_utf8(true);
    let client_addr = (
        if secure {
            ksip_observe::Transport::Wss
        } else {
            ksip_observe::Transport::Ws
        },
        local,
        Some(peer),
    );
    let server_addr = (
        ksip_observe::Transport::Ws,
        upstream_local.get(),
        Some(state.upstream),
    );
    bridge(
        (downstream, downstream_codec, client_addr),
        (upstream.seal(), upstream_codec, server_addr),
        peer,
        secure,
        state,
    )
    .await;
}

type Observation = (
    ksip_observe::Transport,
    Option<SocketAddr>,
    Option<SocketAddr>,
);

async fn send(io: &Io<Sealed>, codec: &ws::Codec, frame: ws::Message) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(1), io.send(frame, codec)).await,
        Ok(Ok(()))
    )
}

async fn bridge(
    (downstream, downstream_codec, client): (Io<Sealed>, ws::Codec, Observation),
    (upstream, upstream_codec, server): (Io<Sealed>, ws::Codec, Observation),
    peer: SocketAddr,
    secure: bool,
    state: State,
) {
    let started = Instant::now();
    let mut last = started;
    let mut window = started;
    let mut count = 0u32;
    let mut policy = policy::Flow::default();
    let mut client_fragments = native::Fragments::default();
    let mut server_fragments = native::Fragments::default();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    loop {
        let (client_side, frame) = tokio::select! {
            _ = tick.tick() => {
                if state.shutdown.load(Ordering::Relaxed) || started.elapsed() > Duration::from_secs(3600) || last.elapsed() > Duration::from_secs(120) { break; }
                continue;
            },
            frame = downstream.recv(&downstream_codec) => (true, frame),
            frame = upstream.recv(&upstream_codec) => (false, frame),
        };
        let Ok(Some(frame)) = frame else { break };
        if window.elapsed() >= Duration::from_secs(1) {
            window = Instant::now();
            count = 0;
        }
        count += 1;
        if count > 100 {
            break;
        }
        let (input, input_codec, output, output_codec) = if client_side {
            (&downstream, &downstream_codec, &upstream, &upstream_codec)
        } else {
            (&upstream, &upstream_codec, &downstream, &downstream_codec)
        };
        let frame = match frame {
            ws::Frame::Close(reason) => {
                let _ = send(input, input_codec, ws::Message::Close(reason)).await;
                let _ = send(output, output_codec, ws::Message::Close(None)).await;
                break;
            }
            ws::Frame::Ping(data) => {
                if !send(input, input_codec, ws::Message::Pong(data)).await {
                    break;
                }
                continue;
            }
            ws::Frame::Pong(_) => continue,
            ws::Frame::Continuation(item) => {
                let fragments = if client_side {
                    &mut client_fragments
                } else {
                    &mut server_fragments
                };
                match fragments.push(item) {
                    Some(frame) => frame,
                    None => continue,
                }
            }
            frame => frame,
        };
        let (bytes, text) = match frame {
            ws::Frame::Text(data) => (data, true),
            ws::Frame::Binary(data) => (data, false),
            _ => break,
        };
        last = Instant::now();
        let Ok(sip) = SipMessage::parse_datagram(&bytes, &ParseLimits::default()) else {
            break;
        };
        let (origin, destination) = if client_side {
            (client, server)
        } else {
            (server, client)
        };
        ksip_observe::received(origin.0, origin.1, origin.2, &sip);
        if client_side && policy.consume_rejected_ack(&sip) {
            continue;
        }
        let allowed = if client_side {
            let eligible = policy.authenticated() && policy::initial_target(&sip).is_some();
            let guest_ok = eligible
                && initial_allowed(
                    &state.runtime,
                    &state.init,
                    &sip,
                    &peer.ip().to_string(),
                    secure,
                );
            if eligible {
                (state.log)(
                    if guest_ok {
                        "guest-approved"
                    } else {
                        "guest-refused"
                    },
                    "INVITE",
                    None,
                );
            }
            policy.client(&sip, guest_ok)
        } else {
            policy.upstream(&sip)
        };
        if !allowed {
            report(
                &state.log,
                if client_side {
                    "client-denied"
                } else {
                    "upstream-denied"
                },
                &sip,
            );
            if client_side
                && matches!(sip.start_line(), StartLine::Request { method, .. } if method != "ACK")
            {
                if matches!(sip.start_line(), StartLine::Request { method, .. } if method == "INVITE")
                {
                    (state.log)("denied", "INVITE", None);
                    if !policy.rejected_invite(&sip) {
                        break;
                    }
                }
                if let Ok(response) = sip.local_response(403, "Forbidden")
                    && let Ok(text) = String::from_utf8(response)
                {
                    if !send(
                        &downstream,
                        &downstream_codec,
                        ws::Message::Text(text.clone().into()),
                    )
                    .await
                    {
                        ksip_observe::send_failed();
                        break;
                    }
                    if ksip_observe::enabled() {
                        ksip_observe::wire(false, client.0, client.1, client.2, text.as_bytes());
                    }
                    continue;
                }
            }
            break;
        }
        let outgoing = if text {
            let Ok(value) = std::str::from_utf8(&bytes) else {
                break;
            };
            ws::Message::Text(value.to_owned().into())
        } else {
            ws::Message::Binary(bytes.clone())
        };
        if !send(output, output_codec, outgoing).await {
            ksip_observe::send_failed();
            break;
        }
        if ksip_observe::enabled() {
            ksip_observe::wire(false, destination.0, destination.1, destination.2, &bytes);
        }
        report(
            &state.log,
            if client_side {
                "upstream-send"
            } else {
                "client-send"
            },
            &sip,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpStream, sync::mpsc, thread};
    use tungstenite::{Message, client::IntoClientRequest};

    #[test]
    #[ignore = "requires the built browser routing component in KSIP_ARTIFACTS"]
    fn real_bridge_replies_to_control_frames_and_denies_unauthenticated_invite() {
        exercise(false);
        exercise(true);
    }

    #[allow(deprecated)] // The workspace pins the ring provider.
    fn exercise(secure: bool) {
        let artifacts = PathBuf::from(std::env::var_os("KSIP_ARTIFACTS").unwrap());
        let component = bounded(&artifacts.join("ws.wasm"), 8 * 1024 * 1024).unwrap();
        let runtime = Arc::new(Runtime::compile(&component).unwrap());
        let init = Arc::new(Initialization {
            generation: 1,
            config_json: b"{}".to_vec(),
            config_digest: "test".into(),
            state_schema: 1,
        });
        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let (ready_tx, ready_rx) = mpsc::channel();
        let upstream = thread::spawn(move || {
            let (socket, _) = upstream_listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut ws = tungstenite::accept_hdr(socket, |_: &Request, mut response: Response| {
                response
                    .headers_mut()
                    .insert("sec-websocket-protocol", HeaderValue::from_static("sip"));
                Ok(response)
            })
            .unwrap();
            ws.send(Message::Ping(b"upstream".to_vec().into())).unwrap();
            assert_eq!(
                ws.read().unwrap(),
                Message::Pong(b"upstream".to_vec().into())
            );
            ready_tx.send(()).unwrap();
            assert_eq!(ws.read().unwrap(), Message::Close(None));
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let tls = native::server_tls_pem(
            include_bytes!("../../../lab/ws-native/test-cert.pem"),
            include_bytes!("../../../lab/ws-native/test-key.pem"),
        )
        .unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let state = State {
            tls,
            runtime,
            init,
            shutdown: shutdown.clone(),
            log: Arc::new(|_, _, _| ()),
            upstream: upstream_addr,
        };
        let edge = thread::spawn(move || {
            ntex::rt::System::new("browser-test", ntex::rt::DefaultRuntime).block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let (socket, peer) = listener.accept().await.unwrap();
                connection(socket, peer, secure, state).await;
            });
        });
        let socket = TcpStream::connect(addr).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        if secure {
            let mut roots = rustls::RootCertStore::empty();
            let cert = CertificateDer::from_pem_slice(include_bytes!(
                "../../../lab/ws-native/test-cert.pem"
            ))
            .unwrap();
            roots.add(cert).unwrap();
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            let client = rustls::ClientConnection::new(
                Arc::new(config),
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
            check_client(
                rustls::StreamOwned::new(client, socket),
                format!("wss://localhost:{}/ws", addr.port()),
                ready_rx,
            );
        } else {
            check_client(socket, format!("ws://{addr}/ws"), ready_rx);
        }
        edge.join().unwrap();
        upstream.join().unwrap();
        shutdown.store(true, Ordering::Relaxed);
    }

    fn check_client(
        socket: impl Read + std::io::Write + std::fmt::Debug,
        url: String,
        ready_rx: mpsc::Receiver<()>,
    ) {
        let mut request = url.into_client_request().unwrap();
        request
            .headers_mut()
            .insert("origin", HeaderValue::from_static("http://localhost:3000"));
        request
            .headers_mut()
            .insert("sec-websocket-protocol", HeaderValue::from_static("sip"));
        let (mut client, response) = tungstenite::client(request, socket).unwrap();
        assert_eq!(response.headers()["sec-websocket-protocol"], "sip");
        ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        client
            .send(Message::Ping(b"downstream".to_vec().into()))
            .unwrap();
        assert_eq!(
            client.read().unwrap(),
            Message::Pong(b"downstream".to_vec().into())
        );
        let invite = "INVITE sip:1001@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bKone\r\nFrom: <sip:1001@sip.lab.invalid>;tag=a\r\nTo: <sip:1001@sip.lab.invalid>\r\nCall-ID: one\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
        client.send(Message::Text(invite.into())).unwrap();
        assert!(
            client
                .read()
                .unwrap()
                .to_text()
                .unwrap()
                .starts_with("SIP/2.0 403")
        );
        let reason = tungstenite::protocol::CloseFrame {
            code: tungstenite::protocol::frame::coding::CloseCode::Normal,
            reason: "private".into(),
        };
        client.close(Some(reason.clone())).unwrap();
        assert_eq!(client.read().unwrap(), Message::Close(Some(reason)));
    }
}
