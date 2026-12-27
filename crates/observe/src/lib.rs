//! Best-effort native observation. Never carry a SIP transaction handle to a sink.
#![forbid(unsafe_code)]
mod config;
mod export;
pub mod external;
pub mod hep;
mod operator;
pub mod privacy;
mod service;
pub mod trace;
pub use hep::Transport;
pub use service::{ObserveUdp, Service, enabled, metrics, received, send_failed, wire};
