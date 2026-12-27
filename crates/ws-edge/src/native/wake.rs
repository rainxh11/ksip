//! Wake a single WS/WSS owner without giving another thread access to its socket.
use crate::Io;
use rustix::event::{EventfdFlags, PollFd, PollFlags, Timespec, eventfd, poll};
use std::{
    cell::Cell,
    io::{self, Read, Write},
    net::TcpStream,
    os::fd::OwnedFd,
    sync::Arc,
};

#[derive(Clone)]
pub(super) struct Signal(Arc<OwnedFd>);

impl Signal {
    pub(super) fn notify(&self) {
        // The queue owns the message. A full counter is already readable and
        // even a missed notification falls back to the bounded idle timeout.
        let _ = rustix::io::write(&*self.0, &1u64.to_ne_bytes());
    }
}

pub(super) struct Stream {
    socket: TcpStream,
    signal: Signal,
    established: Cell<bool>,
}

impl Stream {
    pub(super) fn new(socket: TcpStream) -> io::Result<(Self, Signal)> {
        let fd = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?;
        let signal = Signal(Arc::new(fd));
        Ok((
            Self {
                socket,
                signal: signal.clone(),
                established: Cell::new(false),
            },
            signal,
        ))
    }
}

impl Io for Stream {
    fn poll_timeout(&self) -> io::Result<()> {
        self.socket.poll_timeout()?;
        self.socket.set_nodelay(true)?;
        self.established.set(true);
        Ok(())
    }
}

impl Io for rustls::StreamOwned<rustls::ServerConnection, Stream> {
    fn poll_timeout(&self) -> io::Result<()> {
        self.sock.poll_timeout()
    }
}

impl Read for Stream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        // Poll below rustls and tungstenite so buffered input is always
        // consumed first. Preserve the original handshake deadline.
        if self.established.get() && !bytes.is_empty() {
            let wake = &*self.signal.0;
            let mut fds = [
                PollFd::new(&self.socket, PollFlags::IN),
                PollFd::new(wake, PollFlags::IN),
            ];
            let idle = Timespec {
                tv_sec: 0,
                tv_nsec: 30_000_000,
            };
            poll(&mut fds, Some(&idle))?;
            if !fds[1].revents().is_empty() {
                rustix::io::read(wake, &mut [0u8; 8])?;
            }
            if fds[0].revents().is_empty() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
        }
        self.socket.read(bytes)
    }
}

impl Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
