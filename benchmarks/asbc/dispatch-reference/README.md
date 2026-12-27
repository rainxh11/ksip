# Synthetic dispatcher reference

This independent, small functional comparison uses Kamailio 6.0.1 and the two pinned Asterisk 20.22.0 instances from `lab/dispatch-asterisk`. It is not a KSIP acceptance test, performance benchmark, or deployable configuration. It contains only synthetic identities and addresses. The test uses an isolated internal `172.29.96.0/24` Docker network, publishes no ports, and removes its uniquely named project and network on exit. Ensure the subnet is free before running. It does not build or download images.

From the repository root in PowerShell, with Linux Docker running:

```powershell
./benchmarks/asbc/dispatch-reference/run.ps1
```

Requires local `ksip:bench-access-kamailio` (built by `benchmarks/asbc/access/kamailio/build.ps1`) and the digest-pinned Asterisk image in `compose.yml`. The runner starts both healthy Asterisks, then Kamailio and a synthetic UDP client in its container. Dispatcher operator commands mark destinations inactive/active; Kamailio OPTIONS probing determines failure and recovery after Docker stops and starts A. The driver permits at most 30 seconds for each health transition and never retries an ambiguous INVITE. The source IP and port are deliberately restricted to this isolated fixture.

## Evidence

On 2026-12-27 the command exited 0 using Kamailio image `sha256:486c03d1f551665565dfd43ed8abebaa49e4f95de6d7908d9b623367e3a78c60` and Asterisk image `sha256:f7a56d5fb95f5b3438654e538c975eac4228a58c95bc5195eda0970b01e2106d`. Five calls received INVITE 200, selected the expected Asterisk IP in SDP, sent ACK and received BYE 200. The sequence was A; mark A inactive and select B while A remains established; complete both dialogs; reactivate A and call A; stop A, wait for inactive health state and call B; restart A, wait for active health state and call A. The runner removed its containers and network. An initial run failed due to a missing `textops` module; the module was loaded before the successful run.

## Limits

The inactive dispatcher state is a selection drain approximation, not a graceful-drain implementation with an independent administrative state. The fixed source IP and single client are not authentication or production relay protection. This scenario does not assert downstream ACK receipt, RTP audio, concurrent calls, retransmission handling, failover of an already sent INVITE, CANCEL, transfers, Asterisk-originated dialog requests, security, or production readiness. It checks BYE response through the route set after the selection change; it does not inspect Asterisk logs for every packet. OPTIONS probe policy and thresholds are lab values. No KSIP behavior is exercised or credited.
