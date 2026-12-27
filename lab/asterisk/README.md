# Isolated Asterisk transaction lab

The lab uses a pinned Asterisk 20.22.0 image and one packaged KSIP image. It
exposes no host ports; the internal network uses `172.29.83.0/24`, KSIP is
`.10:5060`, the two Asterisk servers are `.11:5060` and `.12:5060`, and SIPp
is `.20:5061`. Synthetic dialplan extension 100 answers and echoes PCMU,
101 returns busy, and 102 rings until cancelled.

From the repository root on a Linux Docker host, build the real proxy guest with
`sdks/rust/build.sh` in the documented SDK image, then run:

```sh
export KSIP_ASTERISK_IMAGE=rainxh11/ksip:0.1.0
docker pull "$KSIP_ASTERISK_IMAGE"
sh lab/asterisk/run.sh
```

Leave `KSIP_ASTERISK_IMAGE` set for the group test below. With the variable
unset, the lab uses the local development image `ksip:lab`.
Each run starts both PBXs but selects only one as the configured upstream.
SIPp sends all initial requests to KSIP, and tests assert signaling through
KSIP for the answer/ACK/BYE, busy/ACK and CANCEL flows. A separate synthetic
RTP exchange checks PCMU echo to the selected PBX. Packet captures at both
Asterisk namespaces and call IDs from SIPp traces verify the selected target,
no INVITE sent to the other PBX, and one logical downstream INVITE branch per call.
Logs, JUnit, JSON and captures are under `artifacts/asterisk/a/` and `/b/`.
The fixed network is internal and test-only. Separate A/B runs show routing to
both configured targets; they do not demonstrate dispatcher policy or failover.


The separately invoked `sh lab/asterisk/run-group.sh` exercises extension 110
when `config/proxy-group.toml` and the corresponding proxy implementation are
available: A returns 503 and B answers. It requires A's 503 before the B INVITE,
distinct A/B branches, ACK to each PBX, and BYE to B. This group scenario is a
separate gate and is not included in `run.sh`.
