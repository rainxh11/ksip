//! An optional local, operator-only lookup. One database per process trust domain.
//! Store only keyed digests of identifiers. Never authorize using a SIP field.
use ring::hmac;
use serde::Deserialize;
use std::{
    collections::VecDeque,
    fs,
    io::{self, Read, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct Entry {
    call: u128,
    trace: u128,
    at: u64,
    queued: Instant,
}
static INDEX: Mutex<VecDeque<Entry>> = Mutex::new(VecDeque::new());
const TTL: Duration = Duration::from_secs(300);

pub fn insert(call: u128, trace: u128, at: u64, queued: Instant) {
    let Ok(mut list) = INDEX.lock() else { return };
    if list.len() >= 8192 {
        list.pop_front();
    }
    list.push_back(Entry {
        call,
        trace,
        at: at / 1_000_000,
        queued,
    });
}
pub fn clear() {
    if let Ok(mut index) = INDEX.lock() {
        index.clear()
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lookup {
    call_id: String,
    from_ms: u64,
    to_ms: u64,
    node_id: String,
}
fn lookup(request: &Lookup, key: &hmac::Key, node: &str) -> Option<Vec<String>> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis() as u64;
    if request.node_id != node
        || !crate::privacy::valid_call_id(&request.call_id)
        || request.from_ms >= request.to_ms
        || request.to_ms - request.from_ms > 300000
        || request.to_ms > now + 5000
        || request.from_ms < now.saturating_sub(305000)
    {
        return None;
    }
    let call = crate::trace::call_key(key, &request.call_id);
    let list = INDEX.lock().ok()?;
    let mut result = Vec::new();
    for entry in list.iter().rev().filter(|e| {
        e.call == call
            && e.queued.elapsed() <= TTL
            && (request.from_ms..=request.to_ms).contains(&e.at)
    }) {
        let trace = format!("{:032x}", entry.trace);
        if !result.contains(&trace) {
            if result.len() >= 8 {
                return None;
            }
            result.push(trace)
        }
    }
    (!result.is_empty()).then_some(result)
}
pub struct Operator {
    socket: UnixListener,
    path: PathBuf,
}
impl Operator {
    pub fn open(dir: &Path) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(dir)?;
        if !dir.is_absolute()
            || !metadata.is_dir()
            || metadata.permissions().mode() & 0o077 != 0
            || metadata.uid() != fs::metadata("/proc/self")?.uid()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private operator directory required",
            ));
        }
        let path = dir.join("observe.sock");
        let socket = UnixListener::bind(&path)?;
        socket.set_nonblocking(true)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(Self { socket, path })
    }
    pub fn poll(&self, key: &hmac::Key, node: Option<&str>) {
        let Ok((mut conn, _)) = self.socket.accept() else {
            return;
        };
        let timeout = Some(Duration::from_millis(50));
        if conn.set_read_timeout(timeout).is_err() || conn.set_write_timeout(timeout).is_err() {
            return;
        }
        let mut buf = [0; 1024];
        let result = conn
            .read(&mut buf)
            .ok()
            .and_then(|n| serde_json::from_slice::<Lookup>(&buf[..n]).ok())
            .and_then(|q| lookup(&q, key, node?));
        if result.is_some() {
            eprintln!("KSIP operator trace lookup granted")
        } else {
            eprintln!("KSIP operator trace lookup denied")
        }
        let _ = serde_json::to_writer(&mut conn, &result);
        let _ = conn.flush();
    }
}
impl Drop for Operator {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        clear()
    }
}
