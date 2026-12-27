use super::*;
use http_body_util::{BodyExt, Full};
use hyper::{
    Request as HttpRequest, Response,
    body::{Body, Bytes},
    client::conn::http1,
};
use hyper_util::rt::TokioIo;
use ksip_config::external::Origin;
use std::{io::Read, net::SocketAddr, os::unix::fs::OpenOptionsExt};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, RootCertStore,
        pki_types::{CertificateDer, ServerName, pem::PemObject},
    },
};

pub(super) fn material(path: &str, max: usize) -> Result<Vec<u8>> {
    if !ksip_config::external::file_ref(path) {
        bail!("invalid material reference");
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        bail!("invalid material");
    }
    let mut bytes = vec![];
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > max {
        bail!("invalid material size");
    }
    Ok(bytes)
}

pub(super) struct Destination {
    pub address: SocketAddr,
    pub authority: String,
    pub paths: Vec<String>,
    pub tls: Option<(TlsConnector, ServerName<'static>)>,
}

impl Destination {
    pub fn new(origin: &Origin) -> Result<Self> {
        let tls = if let Some(file) = &origin.ca_file {
            let mut roots = RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(&material(file, 65536)?) {
                roots.add(cert?)?;
            }
            if roots.is_empty() {
                bail!("missing trust anchors");
            }
            #[allow(deprecated)] // KSIP's pinned Ring provider, no post-quantum suites.
            let config = ClientConfig::builder_with_provider(Arc::new(
                tokio_rustls::rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
            Some((
                TlsConnector::from(Arc::new(config)),
                ServerName::try_from(origin.host.clone())?,
            ))
        } else {
            None
        };
        Ok(Self {
            address: origin.address,
            authority: format!("{}:{}", origin.host, origin.address.port()),
            paths: origin.paths.clone(),
            tls,
        })
    }

    fn allows<B>(&self, request: &HttpRequest<B>) -> bool {
        let uri = request.uri();
        request.method() == hyper::Method::GET
            && uri.scheme_str() == Some(if self.tls.is_some() { "https" } else { "http" })
            && uri.authority().map(|a| a.as_str()) == Some(self.authority.as_str())
            && uri.query().is_none()
            && self.paths.iter().any(|s| s == uri.path())
            && request.headers().len() == 1
            && request
                .headers()
                .get("host")
                .is_some_and(|h| h.as_bytes() == self.authority.as_bytes())
    }

    pub async fn connect(&self, scope: &Scope, limit: Duration) -> Result<Connection, Error> {
        if !scope.live() {
            return Err(Error::HttpRequestDenied);
        }
        timeout(limit.min(Duration::from_millis(200)), async {
            let stream = TcpStream::connect(self.address)
                .await
                .map_err(|_| Error::ConnectionRefused)?;
            if !scope.live() {
                return Err(Error::HttpRequestDenied);
            }
            if let Some((connector, name)) = &self.tls {
                let stream = connector
                    .connect(name.clone(), stream)
                    .await
                    .map_err(|_| Error::TlsCertificateError)?;
                Connection::start(stream).await
            } else {
                Connection::start(stream).await
            }
        })
        .await
        .map_err(|_| Error::ConnectionTimeout)?
    }
}

/// One fixed-origin HTTP/1 connection. Dropping a faulty lease closes its driver.
pub(super) struct Connection {
    sender: http1::SendRequest<Full<Bytes>>,
    driver: tokio::task::JoinHandle<()>,
}
impl Drop for Connection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl Connection {
    pub fn closed(&self) -> bool {
        self.sender.is_closed() || self.driver.is_finished()
    }
    async fn start(
        stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    ) -> Result<Self, Error> {
        let (sender, conn) = http1::Builder::new()
            .max_headers(32)
            .max_buf_size(16384)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|_| Error::HttpProtocolError)?;
        Ok(Self {
            sender,
            driver: tokio::spawn(async move {
                let _ = conn.await;
            }),
        })
    }
    pub async fn exchange(
        &mut self,
        scope: &Scope,
        request: HttpRequest<Full<Bytes>>,
        options: RequestOptions,
    ) -> Result<(u16, Bytes), Error> {
        if !scope.live() {
            return Err(Error::HttpRequestDenied);
        }
        let max = Duration::from_millis(450);
        let response = timeout(
            options.first_byte_timeout.unwrap_or(max).min(max),
            self.sender.send_request(request),
        )
        .await
        .map_err(|_| Error::ConnectionReadTimeout)?
        .map_err(|_| Error::ConnectionTerminated)?;
        if response.status().is_informational()
            || response.headers().contains_key("content-encoding")
        {
            return Err(Error::HttpProtocolError);
        }
        let status = response.status().as_u16();
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = timeout(
            options.between_bytes_timeout.unwrap_or(max).min(max),
            body.frame(),
        )
        .await
        .map_err(|_| Error::ConnectionReadTimeout)?
        {
            let part = frame
                .map_err(|_| Error::HttpResponseIncomplete)?
                .into_data()
                .map_err(|_| Error::HttpProtocolError)?;
            if !scope.spend(part.len()) {
                return Err(Error::HttpResponseBodySize(None));
            }
            bytes.extend_from_slice(&part);
        }
        Ok((status, bytes.into()))
    }
}

type Done = Box<dyn Future<Output = Result<(), Error>> + Send>;
type SendRequest = Box<dyn Future<Output = Result<(Response<WasiBody>, Done), Error>> + Send>;
impl WasiHttpHooks for Hooks {
    fn send_request(
        &mut self,
        request: HttpRequest<WasiBody>,
        opts: Option<RequestOptions>,
        _: Done,
    ) -> SendRequest {
        let scope = self.0.clone();
        let mut span = scope.control.correlation.start("ksip.wasi.http", 0);
        let index = scope
            .registry
            .origins
            .iter()
            .position(|d| d.allows(&request));
        // Record before a task can outlive the callback or a trap can race dispatch.
        let approved = scope.live() && index.is_some() && scope.attempt();
        Box::new(async move {
            if !approved {
                span.result(Observed::Denied);
                return Err(Error::HttpRequestDenied);
            }
            let opts = opts.unwrap_or_default();
            let destination = &scope.registry.origins[index.unwrap()];
            let (parts, mut body) = request.into_parts();
            let result = tokio::time::timeout_at(scope.deadline.into(), async {
                if !body.is_end_stream() && body.frame().await.is_some() {
                    return Err(Error::HttpRequestDenied);
                }
                let request = HttpRequest::get(parts.uri.path())
                    .header("host", &destination.authority)
                    .body(Full::new(Bytes::new()))
                    .map_err(|_| Error::HttpRequestUriInvalid)?;
                let mut conn = destination
                    .connect(
                        &scope,
                        opts.connect_timeout.unwrap_or(Duration::from_millis(200)),
                    )
                    .await?;
                let (status, data) = conn.exchange(&scope, request, opts).await?;
                span.bytes(data.len());
                let response = Response::builder()
                    .status(status)
                    .body(Full::new(data).map_err(|e| match e {}).boxed_unsync())
                    .map_err(|_| Error::HttpProtocolError)?;
                let done: Done = Box::new(async { Ok(()) });
                Ok((response, done))
            })
            .await
            .unwrap_or(Err(Error::ConnectionReadTimeout));
            span.result(match &result {
                Ok(_) => Observed::Success,
                Err(Error::ConnectionReadTimeout) => Observed::Deadline,
                Err(Error::HttpRequestDenied) => Observed::Denied,
                _ => Observed::Failed,
            });
            result
        })
    }
    fn p2_outgoing_body_chunk_size(&mut self) -> usize {
        4096
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authorize_exact_get_only_and_reject_authority_confusion() {
        let d = Destination::new(&Origin {
            host: "billing.internal".into(),
            address: "172.29.77.10:8080".parse().unwrap(),
            ca_file: None,
            paths: vec!["/allow".into()],
        })
        .unwrap();
        let uri = "http://billing.internal:8080/allow";
        let request = || HttpRequest::get(uri).header("host", &d.authority);
        assert!(d.allows(&request().body(()).unwrap()));
        for wrong in [
            "https://billing.internal:8080/allow",
            "http://billing.internal:8080/allow?x=y",
            "http://billing.internal:8080/allow/../other",
            "http://denied.internal:8080/allow",
            "http://billing.internal:9090/allow",
            "http://172.29.77.10:8080/allow",
        ] {
            assert!(!d.allows(&request().uri(wrong).body(()).unwrap()));
        }
        for extra in [
            "host",
            "proxy-authorization",
            "authorization",
            "upgrade",
            "connection",
            "cookie",
        ] {
            assert!(!d.allows(&request().header(extra, "test").body(()).unwrap()));
        }
        assert!(
            !d.allows(
                &HttpRequest::get(uri)
                    .header("host", "denied.internal")
                    .body(())
                    .unwrap()
            )
        );
        assert!(!d.allows(&request().method("CONNECT").body(()).unwrap()));
    }
}
