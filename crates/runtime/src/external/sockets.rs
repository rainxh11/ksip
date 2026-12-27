//! Preview 2 outbound client subset. Unlinked operations fail at staging.
use super::*;
use std::{
    io::ErrorKind,
    net::{Shutdown, SocketAddr},
    pin::Pin,
};
use tokio::net::TcpStream;
use wasmtime_wasi::p2::bindings::sockets::{
    network::{ErrorCode as Code, IpAddress, IpAddressFamily, IpSocketAddress},
    tcp::ShutdownType,
};
use wasmtime_wasi_io::{
    IoView, async_trait,
    bytes::Bytes,
    poll::{Pollable, subscribe},
    streams::{
        DynInputStream, DynOutputStream, InputStream, OutputStream, StreamError, StreamResult,
    },
};

struct Network;
struct Answers(Option<IpAddress>);
#[async_trait]
impl Pollable for Answers {
    async fn ready(&mut self) {}
}

type Connect = Pin<Box<dyn Future<Output = Result<Arc<TcpStream>, Code>> + Send>>;
enum Socket {
    New,
    Connecting(Connect),
    Connected(Arc<TcpStream>),
    Open(Arc<TcpStream>),
    Failed(Code),
}

#[async_trait]
impl Pollable for Socket {
    async fn ready(&mut self) {
        if let Self::Connecting(future) = self {
            *self = match future.await {
                Ok(stream) => Self::Connected(stream),
                Err(e) => Self::Failed(e),
            };
        }
    }
}
struct Reader(Arc<TcpStream>, Arc<Scope>);
#[async_trait]
impl Pollable for Reader {
    async fn ready(&mut self) {
        let _ = self.0.readable().await;
    }
}
#[async_trait]
impl InputStream for Reader {
    fn read(&mut self, n: usize) -> StreamResult<Bytes> {
        let left = self.1.remaining.load(Ordering::Acquire);
        if left == 0 || !self.1.live() {
            return Err(StreamError::Closed);
        }
        if n == 0 {
            return Ok(Bytes::new());
        }
        let mut bytes = vec![0; n.min(left).min(4096)];
        match self.0.try_read(&mut bytes) {
            Ok(0) => Err(StreamError::Closed),
            Ok(n) if self.1.spend(n) => {
                bytes.truncate(n);
                Ok(bytes.into())
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(Bytes::new()),
            _ => Err(StreamError::Closed),
        }
    }
}
struct Writer(Arc<TcpStream>, Arc<Scope>, Bytes);
#[async_trait]
impl Pollable for Writer {
    async fn ready(&mut self) {
        while !self.2.is_empty() && self.1.live() {
            if self.0.writable().await.is_err() || self.flush().is_err() {
                break;
            }
        }
    }
}
#[async_trait]
impl OutputStream for Writer {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        if !self.2.is_empty() || bytes.len() > 4096 || !self.1.spend(bytes.len()) {
            return Err(StreamError::Closed);
        }
        self.2 = bytes;
        self.flush()
    }
    fn flush(&mut self) -> StreamResult<()> {
        if !self.1.live() {
            return Err(StreamError::Closed);
        }
        while !self.2.is_empty() {
            match self.0.try_write(&self.2) {
                Ok(0) => return Err(StreamError::Closed),
                Ok(n) => self.2 = self.2.slice(n..),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => return Err(StreamError::Closed),
            }
        }
        Ok(())
    }
    fn check_write(&mut self) -> StreamResult<usize> {
        self.flush()?;
        if !self.2.is_empty() {
            return Ok(0);
        }
        let n = self.1.remaining.load(Ordering::Acquire).min(4096);
        if n == 0 {
            return Err(StreamError::Closed);
        }
        Ok(n)
    }
}

fn scope(state: &State) -> Arc<Scope> {
    state.external.as_ref().unwrap().hooks.0.clone()
}

fn drop_resource<T: Send + 'static>(
    mut store: wasmtime::StoreContextMut<'_, State>,
    rep: u32,
) -> Result<()> {
    store
        .data_mut()
        .table()
        .delete(Resource::<T>::new_own(rep))?;
    Ok(())
}

pub(super) fn link(linker: &mut Linker<State>, dns: bool) -> Result<()> {
    let mut net = linker.instance("wasi:sockets/network@0.2.12")?;
    net.resource(
        "network",
        ResourceType::host::<Network>(),
        drop_resource::<Network>,
    )?;
    let mut instance = linker.instance("wasi:sockets/instance-network@0.2.12")?;
    instance.func_wrap("instance-network", |mut s, (): ()| {
        s.data_mut().charge()?;
        Ok((s.data_mut().table().push(Network)?,))
    })?;
    if dns {
        let mut names = linker.instance("wasi:sockets/ip-name-lookup@0.2.12")?;
        names.resource(
            "resolve-address-stream",
            ResourceType::host::<Answers>(),
            drop_resource::<Answers>,
        )?;
        names.func_wrap(
            "resolve-addresses",
            |mut s, (net, name): (Resource<Network>, String)| {
                let state = s.data_mut();
                state.charge()?;
                state.table().get(&net)?;
                let scope = scope(state);
                let mut span = scope.control.correlation.start("ksip.wasi.dns", 0);
                let Some(pin) = scope
                    .registry
                    .profile
                    .dns
                    .iter()
                    .find(|pin| scope.live() && pin.name == name)
                else {
                    span.result(Observed::Denied);
                    return Ok((Err(Code::AccessDenied),));
                };
                span.result(Observed::Success);
                let [a, b, c, d] = pin.address.octets();
                Ok((Ok(state
                    .table()
                    .push(Answers(Some(IpAddress::Ipv4((a, b, c, d)))))?),))
            },
        )?;
        names.func_wrap(
            "[method]resolve-address-stream.resolve-next-address",
            |mut s, (r,): (Resource<Answers>,)| {
                let state = s.data_mut();
                state.charge()?;
                Ok((Ok::<_, Code>(state.table().get_mut(&r)?.0.take()),))
            },
        )?;
        names.func_wrap(
            "[method]resolve-address-stream.subscribe",
            |mut s, (r,): (Resource<Answers>,)| Ok((subscribe(s.data_mut().table(), r)?,)),
        )?;
    }
    linker
        .instance("wasi:sockets/tcp-create-socket@0.2.12")?
        .func_wrap(
            "create-tcp-socket",
            |mut s, (family,): (IpAddressFamily,)| {
                s.data_mut().charge()?;
                if !matches!(family, IpAddressFamily::Ipv4) || !scope(s.data()).live() {
                    return Ok((Err(Code::AccessDenied),));
                }
                Ok((Ok(s.data_mut().table().push(Socket::New)?),))
            },
        )?;
    let mut tcp = linker.instance("wasi:sockets/tcp@0.2.12")?;
    tcp.resource(
        "tcp-socket",
        ResourceType::host::<Socket>(),
        drop_resource::<Socket>,
    )?;
    tcp.func_wrap(
        "[method]tcp-socket.start-connect",
        |mut s, (socket, net, addr): (Resource<Socket>, Resource<Network>, IpSocketAddress)| {
            let state = s.data_mut();
            state.charge()?;
            state.table().get(&net)?;
            let scope = scope(state);
            let socket = state.table().get_mut(&socket)?;
            if !matches!(socket, Socket::New) {
                return Ok((Err(Code::InvalidState),));
            }
            let addr: SocketAddr = addr.into();
            let mut span = scope.control.correlation.start("ksip.wasi.tcp", 0);
            if !scope.registry.profile.tcp.contains(&addr) || !scope.attempt() {
                span.result(Observed::Denied);
                return Ok((Err(Code::AccessDenied),));
            }
            *socket = Socket::Connecting(Box::pin(async move {
                if !scope.live() {
                    return Err(Code::AccessDenied);
                }
                let result =
                    tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(addr))
                        .await
                        .map_err(|_| Code::Timeout)
                        .and_then(|v| v.map(Arc::new).map_err(|_| Code::ConnectionRefused));
                span.result(match result {
                    Ok(_) => Observed::Success,
                    Err(Code::Timeout) => Observed::Deadline,
                    _ => Observed::Failed,
                });
                result
            }));
            Ok((Ok(()),))
        },
    )?;
    tcp.func_wrap(
        "[method]tcp-socket.subscribe",
        |mut s, (socket,): (Resource<Socket>,)| Ok((subscribe(s.data_mut().table(), socket)?,)),
    )?;
    tcp.func_wrap(
        "[method]tcp-socket.finish-connect",
        |mut s, (socket,): (Resource<Socket>,)| {
            let state = s.data_mut();
            state.charge()?;
            let scope = scope(state);
            let table = state.table();
            let sock = table.get_mut(&socket)?;
            // finish-connect may be the guest's first poll of this operation.
            // Poll once without blocking even if it did not subscribe first.
            if let Socket::Connecting(future) = sock {
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                if let std::task::Poll::Ready(result) = future.as_mut().poll(&mut cx) {
                    *sock = match result {
                        Ok(stream) => Socket::Connected(stream),
                        Err(e) => Socket::Failed(e),
                    };
                }
            }
            let stream = match sock {
                Socket::Connected(c) => c.clone(),
                Socket::Connecting(_) => return Ok((Err(Code::WouldBlock),)),
                Socket::Failed(code) => return Ok((Err(*code),)),
                _ => return Ok((Err(Code::NotInProgress),)),
            };
            *sock = Socket::Open(stream.clone());
            let reader: DynInputStream = Box::new(Reader(stream.clone(), scope.clone()));
            let writer: DynOutputStream = Box::new(Writer(stream, scope, Bytes::new()));
            Ok((Ok((
                table.push_child(reader, &socket)?,
                table.push_child(writer, &socket)?,
            )),))
        },
    )?;
    tcp.func_wrap(
        "[method]tcp-socket.shutdown",
        |mut s, (socket, how): (Resource<Socket>, ShutdownType)| {
            let state = s.data_mut();
            state.charge()?;
            let Socket::Open(stream) = state.table().get(&socket)? else {
                return Ok((Err(Code::InvalidState),));
            };
            let how = match how {
                ShutdownType::Receive => Shutdown::Read,
                ShutdownType::Send => Shutdown::Write,
                ShutdownType::Both => Shutdown::Both,
            };
            Ok((socket2::SockRef::from(stream.as_ref())
                .shutdown(how)
                .map_err(|_| Code::InvalidState),))
        },
    )?;
    Ok(())
}
