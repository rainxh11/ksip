# Startup DNS pin lab

Run `sh lab/dns/run.sh` from the repository root after building `ksip:dns` with `KSIP_FEATURES=dns-pin` and producing `artifacts/proxy.wasm`. All traffic stays on an internal Docker subnet. A synthetic authoritative DNS service returns one SRV/A target with a 15-second TTL; another returns a different private address. SIPp is the real downstream UAS. The probe establishes a call, ACKs it, waits past the TTL, verifies a new INVITE gets 503, and tears down the established dialog with BYE. A packet capture confirms no additional downstream logical INVITE. A second startup must reject the mismatched A record. Logs and synthetic packet capture are in ignored `artifacts/dns/`.

The lab checks one fixed UDP target and does not establish DNSSEC, refresh, failover, general RFC 3263 interoperability or public-network behavior.
