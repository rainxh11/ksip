//! Bounded SIP over WebSocket edge.
/// Native SIP WebSocket connection ownership.
pub mod native;
mod policy;
mod standalone;

use ksip_runtime::{
    Decision, Initialization, Metadata, Request as GuestRequest, Runtime, Transport,
};
use ksip_sip::{Message as SipMessage, ParseLimits, StartLine};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::Deserialize;
use std::{
    error::Error,
    fs::File,
    io::{self, Read},
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use tungstenite::{
    handshake::server::{ErrorResponse, Request, Response},
    http::{HeaderValue, StatusCode},
};

const UPSTREAM: &str = "172.29.91.11:8088";
const MAX_MESSAGE: usize = 65_535;
const MAX_FLOWS: usize = 32;
/// Receives only fixed event and method names, plus a numeric status if present.
pub type Logger = Arc<dyn Fn(&'static str, &'static str, Option<u16>) + Send + Sync>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    ws_listen: SocketAddr,
    wss_listen: SocketAddr,
    certificate: PathBuf,
    private_key: PathBuf,
    component: PathBuf,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid browser edge configuration or input",
    )
}
fn bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut data)?;
    if data.is_empty() || data.len() as u64 > limit {
        return Err(invalid());
    }
    Ok(data)
}
fn handshake(req: &Request, mut response: Response) -> Result<Response, ErrorResponse> {
    let ok = req
        .uri()
        .path_and_query()
        .is_some_and(|p| p.as_str() == "/ws")
        && req.headers().get_all("origin").iter().count() == 1
        && req
            .headers()
            .get("origin")
            .is_some_and(|v| v == "http://localhost:3000")
        && req
            .headers()
            .get_all("sec-websocket-protocol")
            .iter()
            .count()
            == 1
        && req
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.split(',').any(|p| p.trim() == "sip"));
    if !ok {
        return Err(tungstenite::http::Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Some("forbidden".into()))
            .expect("static response"));
    }
    response
        .headers_mut()
        .insert("sec-websocket-protocol", HeaderValue::from_static("sip"));
    Ok(response)
}
fn initial_allowed(
    runtime: &Runtime,
    init: &Initialization,
    msg: &SipMessage,
    source: &str,
    secure: bool,
) -> bool {
    let Some(uri) = policy::initial_target(msg) else {
        return false;
    };
    let req = GuestRequest {
        metadata: Metadata {
            method: "INVITE".into(),
            request_uri: uri.into(),
            source_address: source.into(),
            listener: "browser".into(),
            protocol: if secure {
                Transport::Wss
            } else {
                Transport::Ws
            },
            transaction_id: None,
            revision: 0,
        },
        headers: vec![],
        body: vec![],
    };
    matches!(runtime.invoke_for_proxy(init, req), Ok(Ok(Decision::Relay(target))) if target.uri == uri && target.listener.is_none())
}
fn report(log: &Logger, direction: &'static str, msg: &SipMessage) {
    match msg.start_line() {
        StartLine::Request { method, .. } => {
            let method = match method.as_str() {
                "REGISTER" => "REGISTER",
                "INVITE" => "INVITE",
                "ACK" => "ACK",
                "CANCEL" => "CANCEL",
                "BYE" => "BYE",
                "REFER" => "REFER",
                "NOTIFY" => "NOTIFY",
                "OPTIONS" => "OPTIONS",
                _ => "OTHER",
            };
            log(direction, method, None);
        }
        StartLine::Response { status, .. } => log(direction, "", Some(*status)),
    }
}
/// Run the isolated browser edge until SIGTERM or SIGINT.
#[allow(deprecated)] // The workspace currently pins the ring provider.
pub fn run(config_path: &Path, log: Logger) -> Result<(), Box<dyn Error>> {
    let config: Config = toml::from_str(std::str::from_utf8(&bounded(config_path, 16 * 1024)?)?)?;
    let cert_bytes = bounded(&config.certificate, 64 * 1024)?;
    let certs = CertificateDer::pem_slice_iter(&cert_bytes).collect::<Result<Vec<_>, _>>()?;
    let key_bytes = bounded(&config.private_key, 64 * 1024)?;
    let mut keys = PrivateKeyDer::pem_slice_iter(&key_bytes);
    let key = keys.next().ok_or_else(invalid)??;
    if certs.is_empty() || keys.next().is_some() {
        return Err(invalid().into());
    }
    let tls = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?,
    );
    let runtime = Arc::new(
        Runtime::compile(&bounded(&config.component, 8 * 1024 * 1024)?).map_err(|_| invalid())?,
    );
    let init = Arc::new(Initialization {
        generation: 1,
        config_json: b"{}".to_vec(),
        config_digest: "browser".into(),
        state_schema: 1,
    });
    if !matches!(runtime.validate(&init), Ok(Ok(()))) {
        return Err(invalid().into());
    }
    let ws = TcpListener::bind(config.ws_listen)?;
    let wss = TcpListener::bind(config.wss_listen)?;
    ws.set_nonblocking(true)?;
    wss.set_nonblocking(true)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, shutdown.clone())?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, shutdown.clone())?;
    standalone::serve(ws, wss, tls, runtime, init, shutdown, log)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_requires_exact_path_origin_and_sip_protocol() {
        fn request(path: &str, origin: &str, protocol: &str) -> Request {
            Request::builder()
                .uri(path)
                .header("origin", origin)
                .header("sec-websocket-protocol", protocol)
                .body(())
                .unwrap()
        }
        let response = || Response::builder().status(101).body(()).unwrap();
        let accepted =
            handshake(&request("/ws", "http://localhost:3000", "sip"), response()).unwrap();
        assert_eq!(accepted.headers()["sec-websocket-protocol"], "sip");
        for (path, origin, protocol) in [
            ("/ws?x=1", "http://localhost:3000", "sip"),
            ("/ws", "http://evil.invalid", "sip"),
            ("/ws", "http://localhost:3000", "chat"),
        ] {
            assert!(handshake(&request(path, origin, protocol), response()).is_err());
        }
    }

    #[test]
    fn ws_and_wss_vias_accept_browser_invalid_contact_without_exposing_credentials() {
        for transport in ["WS", "WSS"] {
            let wire = format!(
                "REGISTER sip:sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/{transport} random.invalid;branch=z9hG4bKone\r\nFrom: <sip:1001@sip.lab.invalid>;tag=a\r\nTo: <sip:1001@sip.lab.invalid>\r\nCall-ID: one\r\nCSeq: 1 REGISTER\r\nContact: <sip:random@random.invalid;transport=ws>;expires=600\r\nAuthorization: Digest opaque-secret\r\nContent-Length: 0\r\n\r\n"
            );
            let sip = SipMessage::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap();
            assert_eq!(sip.transaction_fields().unwrap().via.transport, transport);
            let mut flow = policy::Flow::default();
            assert!(flow.client(&sip, false));
        }
    }

    #[test]
    #[ignore = "requires built SDK guest artifacts"]
    fn ws_component_proposes_only_exact_known_invites() {
        let root = std::env::var_os("KSIP_ARTIFACTS").expect("KSIP_ARTIFACTS");
        let component = bounded(&PathBuf::from(root).join("ws.wasm"), 8 * 1024 * 1024).unwrap();
        let runtime = Runtime::compile(&component).unwrap();
        let init = Initialization {
            generation: 1,
            config_json: b"{}".to_vec(),
            config_digest: "test".into(),
            state_schema: 1,
        };
        for (uri, expected) in [
            ("sip:1001@sip.lab.invalid", true),
            ("sip:9999@sip.lab.invalid", false),
        ] {
            let wire = format!(
                "INVITE {uri} SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bKone\r\nFrom: <sip:1001@sip.lab.invalid>;tag=a\r\nTo: <{uri}>\r\nCall-ID: one\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
            );
            let sip = SipMessage::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap();
            assert_eq!(
                initial_allowed(&runtime, &init, &sip, "127.0.0.1", false),
                expected
            );
        }
    }
}
