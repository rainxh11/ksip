//! Connect only to a synthetic loopback DNS fixture; never sends SIP traffic.
#[cfg(feature = "dns-hickory")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use ksip_transport::dns::{self, Authorization, Request, Scheme, Transport, wire::UdpResolver};
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::{Duration, Instant},
    };
    struct Grants;
    impl Authorization for Grants {
        fn host_allowed(&self, host: &str) -> bool {
            [
                "sip.lab.invalid",
                "_sip._udp.sip.lab.invalid",
                "node.lab.invalid",
            ]
            .contains(&host)
        }
        fn ip_allowed(&self, host: &str, ip: IpAddr) -> bool {
            host == "node.lab.invalid" && ip == IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))
        }
    }
    let dns: SocketAddr = std::env::args()
        .nth(1)
        .ok_or("pass a loopback nameserver IP:port")?
        .parse()?;
    if !dns.ip().is_loopback() {
        return Err("nameserver must be loopback".into());
    }
    let names = [
        "sip.lab.invalid",
        "_sip._udp.sip.lab.invalid",
        "node.lab.invalid",
    ];
    let mut resolver = UdpResolver::new(dns, &names, Duration::from_millis(250))
        .map_err(|e| format!("resolver: {e:?}"))?;
    let request = Request {
        host: "sip.lab.invalid".into(),
        scheme: Scheme::Sip,
        transport: Some(Transport::Udp),
        port: None,
    };
    let deadline = Instant::now() + Duration::from_secs(1);
    // This single-target fixture has no load-balancing decision; production must supply uniform randomness.
    let plan = dns::resolve_with_deadline(
        &mut resolver,
        &Grants,
        &request,
        &[Transport::Udp],
        0,
        deadline,
        |_| 0,
    )
    .map_err(|e| format!("resolve: {e:?}"))?;
    let target = plan.current(0).map_err(|e| format!("plan: {e:?}"))?;
    let approved_targets = [SocketAddr::from(([192, 0, 2, 7], 5060))];
    if !approved_targets.contains(&target.address) || target.transport != Transport::Udp {
        return Err("target outside configured grant".into());
    }
    println!("selected {} over {:?}", target.address, target.transport);
    Ok(())
}
#[cfg(not(feature = "dns-hickory"))]
fn main() {
    eprintln!("enable the dns-hickory feature");
    std::process::exit(1);
}
