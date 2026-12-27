//! Bounded UDP admission with separate reserves for existing protocol state.
use std::collections::HashMap;
use std::net::IpAddr;

const GLOBAL_RATE: u64 = 2_000;
const GLOBAL_BURST: u64 = 4_000;
const SOURCE_RATE: u64 = 100;
const SOURCE_BURST: u64 = 200;
const MAX_SOURCES: usize = 4_096;
const IDLE_MS: u64 = 10_000;

#[derive(Debug)]
struct Bucket {
    tokens: u64,
    updated: u64,
}
impl Bucket {
    fn new(burst: u64, now: u64) -> Self {
        Self {
            tokens: burst * 1000,
            updated: now,
        }
    }
    fn refill(&mut self, now: u64, rate: u64, burst: u64) {
        self.tokens = self
            .tokens
            .saturating_add(now.saturating_sub(self.updated).saturating_mul(rate))
            .min(burst * 1000);
        self.updated = self.updated.max(now);
    }
}

/// Aggregate counters contain no addresses or SIP data.
#[derive(Debug, Default)]
pub struct Counters {
    pub admitted: u64,
    pub correlated: u64,
    pub source_limited: u64,
    pub global_limited: u64,
    pub table_full: u64,
    pub preparse_limited: u64,
    pub correlated_limited: u64,
}

/// Per-process limits, using integer milli-tokens and a caller-supplied monotonic clock.
struct Lane {
    global: Bucket,
    sources: HashMap<IpAddr, Bucket>,
    global_rate: u64,
    global_burst: u64,
    source_rate: u64,
    source_burst: u64,
    proxy_peers: Option<([IpAddr; 2], u64)>,
    next_cleanup: u64,
}
pub struct Admission {
    preparse: Lane,
    normal: Lane,
    reserve: Lane,
    pub counters: Counters,
}
#[derive(Clone, Copy)]
enum Rejection {
    Global,
    Source,
    Table,
}
impl Lane {
    fn new(
        now: u64,
        global_rate: u64,
        global_burst: u64,
        source_rate: u64,
        source_burst: u64,
    ) -> Self {
        Self {
            global: Bucket::new(global_burst, now),
            sources: HashMap::new(),
            global_rate,
            global_burst,
            source_rate,
            source_burst,
            proxy_peers: None,
            next_cleanup: now,
        }
    }
    fn allow(&mut self, ip: IpAddr, now: u64) -> Result<(), Rejection> {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            ip => ip,
        };
        self.global.refill(now, self.global_rate, self.global_burst);
        if self.global.tokens < 1000 {
            return Err(Rejection::Global);
        }
        if !self.sources.contains_key(&ip) && self.sources.len() == MAX_SOURCES {
            if now >= self.next_cleanup {
                self.sources
                    .retain(|_, b| now.saturating_sub(b.updated) < IDLE_MS);
                self.next_cleanup = now.saturating_add(1_000);
            }
            if self.sources.len() == MAX_SOURCES {
                return Err(Rejection::Table);
            }
        }
        let (rate, burst) = match self.proxy_peers {
            Some((peers, rate)) if peers.contains(&ip) => (rate, rate * 2),
            _ => (self.source_rate, self.source_burst),
        };
        let source = self
            .sources
            .entry(ip)
            .or_insert_with(|| Bucket::new(burst, now));
        source.refill(now, rate, burst);
        if source.tokens < 1000 {
            return Err(Rejection::Source);
        }
        source.tokens -= 1000;
        self.global.tokens -= 1000;
        Ok(())
    }
}
impl Admission {
    /// Preserve both global budgets and the pre-parse lane. Only the
    /// per-source buckets for the configured peer IPs change.
    pub fn for_proxy(now: u64, proxy: Option<&ksip_config::Proxy>) -> Self {
        let mut admission = Self::new(now);
        if let Some(proxy) = proxy
            && let Some(rate @ 100..=1000) = proxy.peer_request_rate
        {
            let peers = [proxy.trusted_ingress.ip(), proxy.upstream.ip()];
            admission.normal.proxy_peers = Some((peers, rate));
            admission.reserve.proxy_peers = Some((peers, rate * 2));
        }
        admission
    }

    pub fn new(now: u64) -> Self {
        Self {
            preparse: Lane::new(now, 20_000, 40_000, 2_000, 4_000),
            normal: Lane::new(now, GLOBAL_RATE, GLOBAL_BURST, SOURCE_RATE, SOURCE_BURST),
            reserve: Lane::new(now, 2_000, 4_000, 200, 400),
            counters: Counters::default(),
        }
    }
    pub fn preparse(&mut self, ip: IpAddr, now: u64) -> bool {
        if self.preparse.allow(ip, now).is_ok() {
            true
        } else {
            self.counters.preparse_limited = self.counters.preparse_limited.saturating_add(1);
            false
        }
    }
    pub fn allow(&mut self, ip: IpAddr, now: u64, correlated: bool) -> bool {
        let lane = if correlated {
            &mut self.reserve
        } else {
            &mut self.normal
        };
        match lane.allow(ip, now) {
            Ok(()) => {
                let c = if correlated {
                    &mut self.counters.correlated
                } else {
                    &mut self.counters.admitted
                };
                *c = c.saturating_add(1);
                true
            }
            Err(reason) => {
                if correlated {
                    self.counters.correlated_limited =
                        self.counters.correlated_limited.saturating_add(1);
                } else {
                    let c = match reason {
                        Rejection::Global => &mut self.counters.global_limited,
                        Rejection::Source => &mut self.counters.source_limited,
                        Rejection::Table => &mut self.counters.table_full,
                    };
                    *c = c.saturating_add(1);
                }
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn peer_budget_is_opt_in_and_keeps_other_sources_and_reserves_separate() {
        let proxy = ksip_config::Proxy {
            advertised: "192.0.2.1:5060".parse().unwrap(),
            trusted_ingress: "192.0.2.2:5061".parse().unwrap(),
            upstream: "192.0.2.3:5060".parse().unwrap(),
            target_domain: "example.invalid".into(),
            max_transactions: 1024,
            peer_request_rate: Some(250),
            trusted_health_options: false,
            group: None,
        };
        let mut a = Admission::for_proxy(0, Some(&proxy));
        for (peer, burst) in [
            (proxy.advertised, 200),
            (proxy.trusted_ingress, 500),
            (proxy.upstream, 500),
        ] {
            for _ in 0..burst {
                assert!(a.allow(peer.ip(), 0, false));
            }
            assert!(!a.allow(peer.ip(), 0, false));
            for _ in 0..2 * burst {
                assert!(a.allow(peer.ip(), 0, true));
            }
            assert!(!a.allow(peer.ip(), 0, true));
            assert!(a.allow(peer.ip(), 10, false));
        }
        assert_eq!(a.normal.global_rate, GLOBAL_RATE);
        assert_eq!(a.reserve.global_rate, 2000);
        assert!(a.preparse.proxy_peers.is_none());
    }
    #[test]
    fn source_limit_refills_and_correlated_bypasses() {
        let mut a = Admission::new(0);
        let ip = "192.0.2.1".parse().unwrap();
        for _ in 0..SOURCE_BURST {
            assert!(a.allow(ip, 0, false));
        }
        assert!(!a.allow(ip, 0, false));
        assert!(a.allow(ip, 0, true));
        assert!(!a.allow(ip, 9, false));
        assert!(a.allow(ip, 10, false));
        assert_eq!(a.counters.source_limited, 2);
        assert_eq!(a.counters.correlated, 1);
    }
    #[test]
    fn reserve_and_preparse_are_bounded_and_sources_are_isolated() {
        let mut a = Admission::new(0);
        let flood = "192.0.2.1".parse().unwrap();
        let other = "192.0.2.2".parse().unwrap();
        for _ in 0..SOURCE_BURST {
            assert!(a.allow(flood, 0, false));
        }
        assert!(!a.allow(flood, 0, false));
        assert!(a.allow(other, 0, false));
        for _ in 0..400 {
            assert!(a.allow(flood, 0, true));
        }
        assert!(!a.allow(flood, 0, true));
        assert!(a.allow(other, 0, true));
        for _ in 0..4000 {
            assert!(a.preparse(flood, 0));
        }
        assert!(!a.preparse(flood, 0));
        assert!(a.preparse(other, 0));
        assert!(a.preparse(flood, 1));
        assert_eq!(a.counters.correlated_limited, 1);
        assert_eq!(a.counters.preparse_limited, 1);
    }
    #[test]
    fn global_limit_and_recovery() {
        let mut a = Admission::new(0);
        for i in 0..GLOBAL_BURST {
            assert!(a.allow(IpAddr::V4(std::net::Ipv4Addr::from(i as u32)), 0, false));
        }
        let ip = "192.0.2.1".parse().unwrap();
        assert!(!a.allow(ip, 0, false));
        assert!(a.allow(ip, 1, false));
        assert_eq!(a.counters.global_limited, 1);
    }

    #[test]
    fn full_source_table_fails_closed_and_expires_idle_entries() {
        let mut a = Admission::new(0);
        for i in 0..MAX_SOURCES {
            assert!(a.allow(
                IpAddr::V4(std::net::Ipv4Addr::from(i as u32)),
                i as u64,
                false
            ));
        }
        let fresh = "192.0.2.1".parse().unwrap();
        assert!(!a.allow(fresh, MAX_SOURCES as u64, false));
        assert_eq!(a.counters.table_full, 1);
        assert!(a.allow(fresh, IDLE_MS + MAX_SOURCES as u64, false));
    }
}
