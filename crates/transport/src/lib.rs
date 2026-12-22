//! Bounded SIP stream framing and verified TCP/TLS building blocks.
pub mod connection;
pub mod dns;
#[cfg(any(test, feature = "dns-hickory"))]
mod dns_pin;
pub mod framing;
