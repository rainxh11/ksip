//! The SIP owner waits for a datagram or a completed policy, whichever comes first.
//! Notifications are hints. The bounded result queue remains authoritative.
use std::{
    net::UdpSocket,
    os::{fd::AsRawFd, unix::net::UnixDatagram},
};

pub(super) struct Notify(Option<(UnixDatagram, UnixDatagram)>);

impl Notify {
    pub(super) fn new() -> Self {
        let pair = UnixDatagram::pair().and_then(|(read, write)| {
            read.set_nonblocking(true)?;
            write.set_nonblocking(true)?;
            Ok((read, write))
        });
        // Descriptor exhaustion degrades to the original bounded UDP timeout.
        Self(pair.ok())
    }

    pub(super) fn signal(&self) {
        if let Some((_, write)) = &self.0 {
            // A full socket already has a wake queued. Never block a worker.
            let _ = write.send(&[1]);
        }
    }

    fn ready(&self, udp: &UdpSocket, timeout: i32) -> bool {
        let Some((read, _)) = &self.0 else {
            return true;
        };
        let mut fds = [udp.as_raw_fd(), read.as_raw_fd()].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        // SAFETY: both descriptors remain borrowed and poll writes at most two
        // revents fields in the live array. No buffer or descriptor escapes.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, timeout) };
        if n <= 0 {
            return false;
        }
        if fds[1].revents & libc::POLLIN != 0 {
            // Bound draining so a busy producer cannot starve SIP timers.
            for _ in 0..64 {
                if read.recv(&mut [0]).is_err() {
                    break;
                }
            }
        }
        fds[0].revents != 0
    }
}

impl super::Workers {
    pub fn wait_input(&self, udp: &UdpSocket) -> bool {
        // If the previous completion batch was full, check UDP without sleeping.
        self.notify
            .ready(udp, if self.has_result() { 0 } else { 20 })
    }
}

pub fn queued(udp: &UdpSocket) -> bool {
    let mut fd = libc::pollfd {
        fd: udp.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: a single live pollfd, with the socket borrowed for the call.
    let n = unsafe { libc::poll(&mut fd, 1, 0) };
    n > 0 && fd.revents & libc::POLLIN != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completed_policy_wakes_idle_owner_but_never_consumes_a_datagram() {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let notify = Notify::new();
        assert!(notify.0.is_some());
        assert!(!queued(&udp));
        notify.signal();
        assert!(!notify.ready(&udp, 1000));
        udp.send_to(b"CANCEL", udp.local_addr().unwrap()).unwrap();
        notify.signal();
        assert!(queued(&udp));
        assert!(notify.ready(&udp, 1000));
        let mut buf = [0; 6];
        assert_eq!(udp.recv(&mut buf).unwrap(), 6);
        assert_eq!(&buf, b"CANCEL");
        assert!(!queued(&udp));
    }
}
