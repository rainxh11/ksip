//! Local-only operator control, anchored to an operator-owned private directory.
use ksip_transport::dispatcher::Registry;
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        io::AsRawFd,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const SOCKET_NAME: &str = "dispatcher.sock";
const MAX_COMMAND: usize = 80;
const CLIENT_DEADLINE: Duration = Duration::from_millis(150);

/// Reads the kernel's effective UID without a subprocess or unsafe code.
fn effective_uid() -> Result<u32, &'static str> {
    let mut text = String::new();
    File::open("/proc/self/status")
        .map_err(|_| "cannot inspect operator identity")?
        .take(8193)
        .read_to_string(&mut text)
        .map_err(|_| "cannot inspect operator identity")?;
    if text.len() > 8192 {
        return Err("cannot inspect operator identity");
    }
    text.lines()
        .find_map(|line| {
            line.strip_prefix("Uid:")
                .and_then(|v| v.split_ascii_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .ok_or("cannot inspect operator identity")
}
fn secure_directory(path: &Path) -> Result<File, &'static str> {
    if !path.is_absolute()
        || path.components().any(|c| {
            !matches!(
                c,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
    {
        return Err("invalid operator directory");
    }
    let uid = effective_uid()?;
    for ancestor in path.ancestors() {
        let meta =
            fs::symlink_metadata(ancestor).map_err(|_| "cannot inspect operator directory")?;
        if !meta.is_dir() || meta.file_type().is_symlink() || (meta.uid() != uid && meta.uid() != 0)
        {
            return Err("unsafe operator directory");
        }
        if ancestor == path {
            if meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
                return Err("unsafe operator directory");
            }
        } else if meta.mode() & 0o022 != 0 && !(meta.uid() == 0 && meta.mode() & 0o1000 != 0) {
            return Err("unsafe operator directory");
        }
    }
    let before = fs::symlink_metadata(path).map_err(|_| "cannot inspect operator directory")?;
    let directory = File::open(path).map_err(|_| "cannot open operator directory")?;
    let after = directory
        .metadata()
        .map_err(|_| "cannot inspect operator directory")?;
    if !after.is_dir()
        || after.uid() != uid
        || after.mode() & 0o7777 != 0o700
        || (before.dev(), before.ino()) != (after.dev(), after.ino())
    {
        return Err("unsafe operator directory");
    }
    Ok(directory)
}
fn serve(mut stream: UnixStream, registry: &Mutex<Registry>) {
    let deadline = Instant::now() + CLIENT_DEADLINE;
    let mut input = Vec::with_capacity(MAX_COMMAND);
    while input.len() < MAX_COMMAND {
        let Some(remaining) = deadline
            .checked_duration_since(Instant::now())
            .filter(|v| !v.is_zero())
        else {
            return;
        };
        if stream.set_read_timeout(Some(remaining)).is_err() {
            return;
        }
        let mut byte = [0u8; 1];
        if stream.read_exact(&mut byte).is_err() {
            return;
        }
        if byte[0] == b'\n' {
            break;
        }
        input.push(byte[0]);
    }
    let command = std::str::from_utf8(&input)
        .ok()
        .and_then(|text| text.split_once(' '));
    let ok = command.is_some_and(|(verb, id)| {
        matches!(verb, "drain" | "resume")
            && registry
                .lock()
                .is_ok_and(|mut r| r.drain(id, verb == "drain").is_ok())
    });
    let _ = stream.set_write_timeout(Some(CLIENT_DEADLINE));
    let _ = stream.write_all(if ok { b"OK\n" } else { b"ERR\n" });
}

pub(super) struct Control {
    stop: mpsc::Sender<()>,
    thread: Option<JoinHandle<()>>,
    directory: File,
    socket: PathBuf,
    identity: (u64, u64),
}
impl Control {
    pub(super) fn start(path: &Path, registry: Arc<Mutex<Registry>>) -> Result<Self, &'static str> {
        let directory = secure_directory(path)?;
        // Anchor operations to the validated open directory even if an ancestor is renamed.
        let socket = PathBuf::from(format!(
            "/proc/self/fd/{}/{}",
            directory.as_raw_fd(),
            SOCKET_NAME
        ));
        match fs::symlink_metadata(&socket) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err("operator socket already exists"),
        }
        let listener = UnixListener::bind(&socket).map_err(|_| "cannot bind operator socket")?;
        let meta = fs::symlink_metadata(&socket).map_err(|_| "cannot inspect operator socket")?;
        if !meta.file_type().is_socket() {
            return Err("invalid operator socket");
        }
        let identity = (meta.dev(), meta.ino());
        if fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).is_err()
            || listener.set_nonblocking(true).is_err()
        {
            if fs::symlink_metadata(&socket)
                .is_ok_and(|m| m.file_type().is_socket() && (m.dev(), m.ino()) == identity)
            {
                let _ = fs::remove_file(&socket);
            }
            return Err("cannot secure operator socket");
        }
        let (stop, rx) = mpsc::channel();
        let thread = thread::spawn(move || {
            loop {
                if rx.try_recv().is_ok() {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _)) => serve(stream, &registry),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if rx.recv_timeout(Duration::from_millis(20)).is_ok() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            stop,
            thread: Some(thread),
            directory,
            socket,
            identity,
        })
    }
}
impl Drop for Control {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        // Never unlink a replacement, a non-socket, or anything outside the open directory.
        if fs::symlink_metadata(&self.socket)
            .is_ok_and(|m| m.file_type().is_socket() && (m.dev(), m.ino()) == self.identity)
        {
            let _ = fs::remove_file(&self.socket);
        }
        let _ = &self.directory;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_transport::{
        dispatcher::{Error as RegistryError, Health, Load, Member},
        dns::{Address, Backend, Error, Naptr, Srv},
        dns_pin::{StartupPinSpec, resolve_with_backend},
    };
    use std::{
        net::{IpAddr, SocketAddr},
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT: AtomicU64 = AtomicU64::new(1);
    struct Fake;
    impl Backend for Fake {
        fn naptr(&mut self, _: &str, _: Instant) -> Result<Vec<Naptr>, Error> {
            unreachable!()
        }
        fn srv(&mut self, _: &str, _: Instant) -> Result<Vec<Srv>, Error> {
            Ok(vec![Srv {
                priority: 0,
                weight: 0,
                port: 5060,
                target: "node.lab.invalid".into(),
                ttl_seconds: 60,
            }])
        }
        fn addresses(&mut self, _: &str, _: Instant) -> Result<Vec<Address>, Error> {
            Ok(vec![Address {
                ip: "172.29.93.11".parse::<IpAddr>().unwrap(),
                ttl_seconds: 60,
            }])
        }
    }
    fn registry() -> Arc<Mutex<Registry>> {
        let spec = StartupPinSpec {
            nameserver: "172.29.93.53:5353".parse::<SocketAddr>().unwrap(),
            owner: "pool.lab.invalid".into(),
            target: "node.lab.invalid".into(),
            expected: "172.29.93.11:5060".parse().unwrap(),
        };
        let pin =
            resolve_with_backend(&spec, &mut Fake, 0, Instant::now() + Duration::from_secs(1))
                .unwrap();
        let mut registry =
            Registry::new(vec![Member::new("a".into(), 1, pin).unwrap()], 1, 1).unwrap();
        registry.record_probe("a", 1, 0, Some(1)).unwrap();
        Arc::new(Mutex::new(registry))
    }
    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "ksip-dispatch-control-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.0.join(SOCKET_NAME));
            let _ = fs::remove_dir(&self.0);
        }
    }
    fn command(path: &Path, data: &[u8]) -> String {
        let mut client = UnixStream::connect(path.join(SOCKET_NAME)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        client.write_all(data).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        response
    }
    #[test]
    fn wire_drain_preserves_existing_reservation_and_resume() {
        let directory = Directory::new();
        let registry = registry();
        let control = Control::start(&directory.0, Arc::clone(&registry)).unwrap();
        assert_eq!(
            fs::symlink_metadata(directory.0.join(SOCKET_NAME))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
        let token = {
            let mut r = registry.lock().unwrap();
            let revision = r.snapshot().revision;
            r.reserve("a", revision, 1, Load::Branch).unwrap()
        };
        let before_drain = registry.lock().unwrap().snapshot().revision;
        assert_eq!(command(&directory.0, b"drain a\n"), "OK\n");
        {
            let mut r = registry.lock().unwrap();
            let snapshot = r.snapshot();
            assert!(snapshot.members[0].draining);
            assert_eq!(snapshot.members[0].branches, 1);
            assert_eq!(
                r.reserve("a", before_drain, 1, Load::Branch),
                Err(RegistryError::Stale)
            );
            assert_eq!(
                r.reserve("a", snapshot.revision, 1, Load::Branch),
                Err(RegistryError::Unavailable)
            );
        }
        assert_eq!(command(&directory.0, b"drain missing\n"), "ERR\n");
        assert_eq!(command(&directory.0, b"resume a extra\n"), "ERR\n");
        assert_eq!(command(&directory.0, b"resume a\n"), "OK\n");
        {
            let mut r = registry.lock().unwrap();
            let snapshot = r.snapshot();
            assert!(!snapshot.members[0].draining);
            assert_eq!(snapshot.members[0].health, Health::Up);
            r.release(token).unwrap();
            assert_eq!(r.snapshot().members[0].branches, 0);
        }
        drop(control);
        assert!(!directory.0.join(SOCKET_NAME).exists());
    }
    #[test]
    fn rejects_unsafe_directories_existing_entries_and_preserves_replacements() {
        let directory = Directory::new();
        fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Control::start(&directory.0, registry()).is_err());
        fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o1700)).unwrap();
        assert!(Control::start(&directory.0, registry()).is_err());
        fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o700)).unwrap();
        let link = directory.0.with_extension("link");
        std::os::unix::fs::symlink(&directory.0, &link).unwrap();
        assert!(Control::start(&link, registry()).is_err());
        fs::remove_file(link).unwrap();
        let path = directory.0.join(SOCKET_NAME);
        fs::write(&path, b"preserve").unwrap();
        assert!(Control::start(&directory.0, registry()).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"preserve");
        fs::remove_file(&path).unwrap();
        let control = Control::start(&directory.0, registry()).unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"replacement").unwrap();
        drop(control);
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
    }
}
