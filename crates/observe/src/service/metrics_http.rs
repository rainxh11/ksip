use std::{
    io,
    net::{SocketAddr, TcpListener},
    sync::mpsc,
    thread::{self, JoinHandle},
};

use ntex::{
    SharedCfg,
    http::{HttpServiceConfig, KeepAlive},
    time::Seconds,
    web::{self, App, HttpResponse, HttpServer},
};

pub(super) struct Listener {
    server: ntex::server::Server,
    join: Option<JoinHandle<()>>,
}

impl Listener {
    pub(super) fn start(addr: SocketAddr) -> io::Result<Self> {
        Self::from_listener(TcpListener::bind(addr)?)
    }

    fn from_listener(listener: TcpListener) -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(1);
        let join = thread::Builder::new()
            .name("ksip-metrics".into())
            .spawn(move || {
                let sys = ntex::rt::System::new("ksip-metrics", ntex::rt::DefaultRuntime);
                if let Err(error) = sys.run(move || {
                    let cfg = SharedCfg::new("metrics").add(
                        HttpServiceConfig::new()
                            .set_max_buf_size(2048)
                            .set_max_start_line_size(2048)
                            .set_max_headers(32)
                            .set_keepalive(KeepAlive::Disabled)
                            .set_headers_read_rate(Seconds(1), Seconds(1), 2048)
                            .set_write_timeout(Seconds(1)),
                    );
                    let server = HttpServer::new(async |_| {
                        App::new().service(web::resource("/metrics").route(web::get().to(
                            async || {
                                HttpResponse::Ok()
                                    .set_header("content-type", "text/plain; version=0.0.4")
                                    .body(super::metrics())
                            },
                        )))
                    })
                    .workers(1)
                    .max_connections(64)
                    .disable_signals()
                    .stop_runtime()
                    .listen(listener, cfg)?
                    .run();
                    let _ = tx.send(server);
                    Ok(())
                }) {
                    eprintln!("KSIP metrics listener stopped: {error}");
                }
            })?;
        match rx.recv() {
            Ok(server) => Ok(Self {
                server,
                join: Some(join),
            }),
            Err(_) => {
                let _ = join.join();
                Err(io::Error::other("metrics listener failed to start"))
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // stop() sends the command synchronously; dropping the future does not cancel it.
        drop(self.server.stop(false));
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpStream,
        time::{Duration, Instant},
    };

    fn request(addr: SocketAddr, request: &[u8]) -> String {
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream.write_all(request).unwrap();
        let mut result = String::new();
        stream.read_to_string(&mut result).unwrap();
        result
    }

    #[test]
    fn socket_requests_and_shutdown_are_isolated_from_partial_client() {
        let raw = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = raw.local_addr().unwrap();
        let service = Listener::from_listener(raw).unwrap();
        let mut stalled = TcpStream::connect(addr).unwrap();
        stalled
            .write_all(b"GET /metrics HTTP/1.1\r\nHost:")
            .unwrap();
        let response = request(addr, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains("text/plain; version=0.0.4"));
        assert!(response.contains("ksip_hep_attempted "));
        let missing = request(addr, b"GET /missing HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
        let wrong_method = request(
            addr,
            b"POST /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(!wrong_method.starts_with("HTTP/1.1 200"), "{wrong_method}");
        let started = Instant::now();
        drop(service);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err());
    }

    #[test]
    fn occupied_address_fails() {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(Listener::start(socket.local_addr().unwrap()).is_err());
    }
}
