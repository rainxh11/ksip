//! Named, deployment-owned clients. A canceled future drops the checked-out
//! connection instead of returning unconsumed frames or session state.
use super::*;
use ksip_config::external::{Kind, Origin, Service};
use std::sync::Mutex;
use tokio::{net::TcpStream, time::timeout};
use zeroize::Zeroizing;
mod postgres;
mod redis;

mod bindings {
    wasmtime::component::bindgen!({
        path:"../../wit/services",
        world:"client",
        imports: { default: async | trappable },
    });
}
use bindings::ksip::services::managed::{
    self as wit, ErrorCode as Code, Failure, Operation, Outcome, Success,
};

pub(super) fn link(linker: &mut Linker<State>) -> Result<()> {
    bindings::Client::add_to_linker::<_, HasSelf<_>>(linker, |state| state)
}

impl wit::Host for State {
    async fn call(&mut self, service: String, op: Operation) -> Result<Result<Success, Failure>> {
        self.charge()?;
        let scope = self.external.as_ref().unwrap().hooks.0.clone();
        let id = operation_id()?;
        Ok(dispatch(&scope, id, &service, op).await)
    }
}

pub(super) fn operation_id() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| wasmtime::format_err!("operation identity unavailable"))?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Intent,
    Attempting,
    Confirmed,
    NotAttempted,
    Unknown,
}
#[derive(Clone)]
pub struct Record {
    pub id: String,
    pub status: Status,
    pub service: String,
}

struct Intent<'a> {
    registry: &'a Registry,
    record: Record,
    span: ksip_observe::external::Span,
    write: bool,
}
impl Intent<'_> {
    fn update(&mut self, status: Status) {
        if status == Status::Attempting && self.write {
            self.span.result(Observed::Unknown);
        }
        self.record.status = status;
        let mut records = self
            .registry
            .journal
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = records.iter_mut().find(|r| r.id == self.record.id) {
            existing.status = status;
        } else {
            if records.len() >= 1024 {
                records.pop_front();
            }
            records.push_back(self.record.clone());
        }
    }
}
impl Drop for Intent<'_> {
    fn drop(&mut self) {
        match self.record.status {
            Status::Intent => self.update(Status::NotAttempted),
            Status::Attempting => self.update(Status::Unknown),
            _ => (),
        }
    }
}

impl Registry {
    pub fn permits_defer(&self, job: &Suspension) -> bool {
        let op = &job.operation;
        !self.revoked()
            && job.continuation.first() == Some(&1)
            && job.continuation.len() <= 256
            && op.method == "GET"
            && op.body.is_empty()
            && op.headers.is_empty()
            && (1..=2000).contains(&op.timeout_ms)
            && self.pools.iter().any(|p| {
                p.config.name == op.service
                    && matches!(&p.config.kind,Kind::Http{get,..} if get.contains(&op.path))
            })
    }

    pub fn prepare_defer(&self, job: &Suspension) -> Option<String> {
        self.permits_defer(job).then(operation_id)?.ok()
    }

    /// The ingress owner commits its revision before dispatch. No Store or
    /// guest resources are captured here, including while waiting for a slot.
    pub async fn deferred(
        self: &Arc<Self>,
        control: Arc<Control>,
        id: String,
        job: Suspension,
        deadline: Instant,
    ) -> Option<Completion> {
        if !self.permits_defer(&job) {
            return None;
        }
        let scope = Scope {
            registry: self.clone(),
            control,
            deadline,
            active: AtomicBool::new(true),
            attempts: AtomicUsize::new(0),
            remaining: AtomicUsize::new(self.profile.bytes),
        };
        if !scope.live() {
            return None;
        }
        let op = Operation::Http(wit::HttpRequest {
            path: job.operation.path,
            body: None,
            idempotency_key: None,
        });
        let cancel = async {
            while scope.live() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        let result = tokio::select! {
            biased;
            _=cancel=>return None,
            result=dispatch(&scope,id.clone(),&job.operation.service,op)=>result,
        };
        if !scope.live() {
            return None;
        }
        let outcome = match result {
            Ok(Success {
                data: Outcome::Response(r),
                ..
            }) if r.body.len() <= 1024 => HttpOutcome::Success(HttpResponse {
                status: r.status,
                body: r.body,
            }),
            Ok(_) => HttpOutcome::Failure(host_error(ErrorCode::LimitExceeded)),
            Err(e) => HttpOutcome::Failure(host_error(match e.code {
                Code::DeadlineExceeded => ErrorCode::Timeout,
                Code::QuotaExceeded | Code::ResponseTooLarge => ErrorCode::LimitExceeded,
                Code::Denied => ErrorCode::Unauthorized,
                _ => ErrorCode::Unavailable,
            })),
        };
        Some(Completion {
            operation_id: id,
            continuation: job.continuation,
            outcome,
        })
    }

    pub fn operation_records(&self) -> Vec<Record> {
        self.journal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }
    pub fn pool_usage(&self) -> Vec<(String, usize, usize, usize)> {
        self.pools
            .iter()
            .map(|p| {
                (
                    p.config.name.clone(),
                    p.config.connections - p.slots.available_permits(),
                    p.idle.lock().unwrap_or_else(|e| e.into_inner()).len(),
                    p.opened.load(Ordering::Relaxed),
                )
            })
            .collect()
    }
    pub fn drain_revoked(&self) {
        if self.revoked() {
            for pool in &self.pools {
                pool.idle.lock().unwrap_or_else(|e| e.into_inner()).clear();
            }
        }
    }
}

pub(super) struct Pool {
    config: Service,
    destination: http::Destination,
    secret: Zeroizing<String>,
    idle: Mutex<Vec<Client>>,
    slots: Semaphore,
    queue: Semaphore,
    opened: AtomicUsize,
    health: Mutex<Health>,
}

/// A short, per-deployment circuit for transport failures. There is no
/// background retry. Recovery requires a new, independently authorized call.
#[derive(Default)]
struct Health {
    failures: u8,
    retry_at: Option<Instant>,
}
impl Health {
    fn available(&self, now: Instant) -> bool {
        self.retry_at.is_none_or(|at| at <= now)
    }
    fn observe(&mut self, result: &Result<Outcome, Code>, now: Instant) {
        match result {
            Ok(_) => *self = Self::default(),
            Err(Code::Unavailable | Code::DeadlineExceeded) => {
                self.failures = self.failures.saturating_add(1);
                if self.failures >= 3 {
                    self.retry_at = Some(now + Duration::from_secs(1));
                }
            }
            _ => {}
        }
    }
}
enum Client {
    Http(http::Connection),
    Postgres(postgres::Connection),
    Redis(redis::Connection),
}
trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}
type Wire = Box<dyn Stream>;
impl Pool {
    pub(super) fn new(service: &Service) -> Result<Self> {
        let secret = Zeroizing::new(
            String::from_utf8(http::material(&service.secret_file, 512)?)
                .map_err(|_| wasmtime::format_err!("invalid service credential"))?,
        );
        if !secret.bytes().all(|b| b.is_ascii_graphic()) {
            bail!("invalid service credential");
        }
        Ok(Self {
            config: service.clone(),
            destination: http::Destination::new(&Origin {
                host: service.host.clone(),
                address: service.address,
                ca_file: service.ca_file.clone(),
                paths: vec![],
            })?,
            secret,
            idle: Mutex::default(),
            slots: Semaphore::new(service.connections),
            queue: Semaphore::new(service.connections * 2),
            opened: AtomicUsize::new(0),
            health: Mutex::default(),
        })
    }
    fn allows(&self, op: &Operation) -> bool {
        match (&self.config.kind, op) {
            (Kind::Http { get, post }, Operation::Http(r)) => match &r.body {
                None => get.contains(&r.path) && r.idempotency_key.is_none(),
                Some(b) => {
                    post.contains(&r.path)
                        && b.len() <= 4096
                        && r.idempotency_key.as_deref().is_some_and(redis::key)
                }
            },
            (Kind::Postgres { statements, .. }, Operation::Query(s) | Operation::Execute(s)) => {
                statements
                    .get(&s.name)
                    .is_some_and(|sql| sql.write == matches!(op, Operation::Execute(_)))
                    && s.parameters.len() <= 16
                    && s.parameters.iter().all(postgres::bounded)
            }
            (Kind::Redis { operations, .. }, _) => redis::allowed(operations, op),
            _ => false,
        }
    }
    async fn connect(&self, scope: &Scope) -> Result<Client, Code> {
        if !scope.live() {
            return Err(Code::Canceled);
        }
        self.opened.fetch_add(1, Ordering::Relaxed);
        if matches!(self.config.kind, Kind::Http { .. }) {
            return self
                .destination
                .connect(scope, Duration::from_millis(200))
                .await
                .map(Client::Http)
                .map_err(|_| Code::Unavailable);
        }
        let mut stream = TcpStream::connect(self.config.address)
            .await
            .map_err(|_| Code::Unavailable)?;
        stream.set_nodelay(true).map_err(|_| Code::Unavailable)?;
        let wire: Wire = if let Some((tls, name)) = &self.destination.tls {
            if matches!(self.config.kind, Kind::Postgres { .. }) {
                postgres::request_tls(&mut stream).await?;
            }
            Box::new(
                tls.connect(name.clone(), stream)
                    .await
                    .map_err(|_| Code::Unavailable)?,
            )
        } else {
            Box::new(stream)
        };
        if !scope.live() {
            return Err(Code::Canceled);
        }
        match &self.config.kind {
            Kind::Postgres { user, database, .. } => {
                postgres::connect(wire, user, database, &self.secret)
                    .await
                    .map(Client::Postgres)
            }
            Kind::Redis { user, .. } => redis::connect(wire, user, &self.secret)
                .await
                .map(Client::Redis),
            _ => Err(Code::Denied),
        }
    }
    async fn execute(
        &self,
        scope: &Scope,
        op: Operation,
        intent: &mut Intent<'_>,
    ) -> Result<Outcome, Code> {
        let _queued = self.queue.try_acquire().map_err(|_| Code::QuotaExceeded)?;
        let _slot = timeout(Duration::from_millis(40), self.slots.acquire())
            .await
            .map_err(|_| Code::QuotaExceeded)?
            .map_err(|_| Code::Unavailable)?;
        // Charge even a failed dial or handshake. Credentials and protocol
        // setup stay host-owned, but the guest cannot repeatedly force them.
        if !scope.spend(request_size_bytes(&op)) || !scope.attempt() {
            return Err(Code::QuotaExceeded);
        }
        let idle = self.idle.lock().unwrap_or_else(|e| e.into_inner()).pop();
        let mut client = match idle {
            Some(Client::Http(c)) if !c.closed() => Client::Http(c),
            Some(Client::Postgres(c)) if !c.closed() => Client::Postgres(c),
            Some(Client::Redis(c)) => Client::Redis(c),
            _ => timeout(Duration::from_millis(220), self.connect(scope))
                .await
                .map_err(|_| Code::DeadlineExceeded)??,
        };
        if !scope.live() {
            return Err(Code::Canceled);
        }
        intent.update(Status::Attempting);
        let response = match (&mut client, &self.config.kind, op) {
            (Client::Http(c), Kind::Http { .. }, Operation::Http(req)) => {
                let mut request = hyper::Request::builder()
                    .uri(req.path)
                    .header("host", &self.destination.authority)
                    .header("authorization", format!("Bearer {}", self.secret.as_str()));
                if let Some(key) = req.idempotency_key {
                    request = request.method("POST").header("idempotency-key", key);
                }
                let body = http_body_util::Full::new(req.body.unwrap_or_default().into());
                let (status, bytes) = c
                    .exchange(
                        scope,
                        request.body(body).map_err(|_| Code::InvalidArgument)?,
                        Default::default(),
                    )
                    .await
                    .map_err(|e| match e {
                        Error::HttpResponseBodySize(_) => Code::ResponseTooLarge,
                        _ => Code::Unavailable,
                    })?;
                Outcome::Response(wit::HttpResponse {
                    status,
                    body: bytes.to_vec(),
                })
            }
            (
                Client::Postgres(c),
                Kind::Postgres { statements, .. },
                Operation::Query(req) | Operation::Execute(req),
            ) => {
                c.query(scope, &statements[&req.name], req.parameters)
                    .await?
            }
            (Client::Redis(c), Kind::Redis { prefix, .. }, op) => c.run(scope, prefix, op).await?,
            _ => return Err(Code::Denied),
        };
        intent.update(Status::Confirmed);
        if scope.live() {
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            if scope.live() {
                idle.push(client);
            }
        }
        Ok(response)
    }
}

// Called only after policy has bounded all list lengths and individual values.
fn request_size_bytes(op: &Operation) -> usize {
    match op {
        Operation::Get(k) | Operation::Delete(k) | Operation::Increment(k) => k.len(),
        Operation::Set(e) => e.key.len() + e.value.len() + 4,
        Operation::Http(r) => {
            r.path.len()
                + r.body.as_ref().map_or(0, Vec::len)
                + r.idempotency_key.as_ref().map_or(0, String::len)
        }
        Operation::Query(q) | Operation::Execute(q) => {
            q.name.len()
                + q.parameters
                    .iter()
                    .map(|v| match v {
                        wit::Scalar::Text(t) | wit::Scalar::DecimalText(t) => t.len(),
                        wit::Scalar::Binary(b) => b.len(),
                        _ => 8,
                    })
                    .sum::<usize>()
        }
    }
}

pub(super) async fn dispatch(
    scope: &Scope,
    id: String,
    service: &str,
    op: Operation,
) -> Result<Success, Failure> {
    let name = match &op {
        Operation::Http(_) => "ksip.service.http",
        Operation::Query(_) | Operation::Execute(_) => "ksip.service.sql",
        _ => "ksip.service.redis",
    };
    let mut span = scope.control.correlation.start(
        name,
        id.get(..16)
            .and_then(|v| u64::from_str_radix(v, 16).ok())
            .unwrap_or_default(),
    );
    let failure = |code| Failure {
        operation_id: id.clone(),
        code,
    };
    if !scope.live() {
        return Err(failure(Code::Canceled));
    }
    let pool = scope
        .registry
        .pools
        .iter()
        .find(|p| p.config.name == service && p.allows(&op))
        .ok_or_else(|| {
            span.result(Observed::Denied);
            failure(Code::Denied)
        })?;
    let write = !matches!(&op, Operation::Get(_) | Operation::Query(_))
        && !matches!(&op,Operation::Http(req) if req.body.is_none());
    let mut intent = Intent {
        span,
        write,
        registry: &scope.registry,
        record: Record {
            id: id.clone(),
            status: Status::Intent,
            service: service.into(),
        },
    };
    intent.update(Status::Intent);
    if !pool
        .health
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .available(Instant::now())
    {
        intent.span.result(Observed::Failed);
        return Err(failure(Code::Unavailable));
    }
    let deadline = scope
        .deadline
        .min(Instant::now() + Duration::from_millis(pool.config.timeout_ms));
    let before = scope.remaining.load(Ordering::Relaxed);
    let outcome = tokio::time::timeout_at(deadline.into(), pool.execute(scope, op, &mut intent))
        .await
        .unwrap_or(Err(Code::DeadlineExceeded));
    pool.health
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .observe(&outcome, Instant::now());
    intent
        .span
        .bytes(before.saturating_sub(scope.remaining.load(Ordering::Relaxed)));
    intent.span.result(match outcome {
        Ok(_) => Observed::Success,
        Err(_) if write && intent.record.status == Status::Attempting => Observed::Unknown,
        Err(Code::Denied) => Observed::Denied,
        Err(Code::Canceled) => Observed::Canceled,
        Err(Code::DeadlineExceeded) => Observed::Deadline,
        Err(_) => Observed::Failed,
    });
    match outcome {
        Ok(data) => Ok(Success {
            operation_id: id,
            data,
        }),
        Err(_) if write && intent.record.status == Status::Attempting => {
            Err(failure(Code::UnknownOutcome))
        }
        Err(code) => Err(failure(code)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transport_faults_back_off_without_replay_or_cross_service_denial() {
        let now = Instant::now();
        let mut health = Health::default();
        for error in [
            Code::DeadlineExceeded,
            Code::Unavailable,
            Code::QuotaExceeded,
            Code::Denied,
        ] {
            health.observe(&Err(error), now);
        }
        assert!(health.available(now));
        health.observe(&Err(Code::Unavailable), now);
        assert!(!health.available(now + Duration::from_millis(999)));
        assert!(Health::default().available(now));
        let later = now + Duration::from_secs(1);
        assert!(health.available(later));
        health.observe(&Ok(Outcome::Stored), later);
        health.observe(&Err(Code::Unavailable), later);
        assert!(health.available(later));
    }
}
