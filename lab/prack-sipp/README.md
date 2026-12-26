# Concurrent SIPp PRACK acceptance

This overlay reuses the pinned Asterisk, stock proxy component, KSIP server and
packet capture from `lab/prack/compose.yml`. It adds a real SIPp 3.7.3 UAC with
eight simultaneous synthetic UDP dialogs to extension 101. Asterisk requires
100rel and emits reliable 180 through `Ringing()`, waits two seconds, answers,
then applies a bounded answer-side wait. No RTP or media quality is asserted.

Build the small SIPp runner image in Linux Docker from the repository root:

```sh
docker build -t ksip-prack-sipp:3.7.3 -f lab/prack-sipp/Dockerfile .
KSIP_PRACK_SERVER_IMAGE=ksip:reviewed-candidate sh lab/prack-sipp/run.sh
```

The runner requires the prebuilt server, stock `artifacts/proxy.wasm`,
`ksip-media-asterisk:20.22.0`, `ksip-dev:0.2.2` and the SIPp image. It never builds,
pulls or retags images. SIPp is pinned to Debian package `1:3.7.3-2`, using the
same digest-pinned build base as `lab/refresh/Dockerfile`. The runner supports
the base lab's `KSIP_PRACK_HOST_ROOT`, `KSIP_PRACK_COMPONENT`,
`KSIP_PRACK_HOST_COMPONENT` and image overrides; `KSIP_PRACK_SIPP_IMAGE` selects
an alternate prebuilt runner image. CLI/daemon path mapping follows the base lab.

The overlay is composed as:

```sh
docker compose -f lab/prack/compose.yml -f lab/prack-sipp/compose.yml ...
```

`run.sh` exports the required base Compose variables, creates fresh private
evidence and an isolated project, explicitly starts only `asterisk`, `ksip` and
`capture`, and runs only `sipp`. The base `probe` must stay stopped: both caller
implementations intentionally use the exact authorized source
`172.29.107.20:5061`. The services publish no host ports. SIPp drops all
capabilities, runs with the operator's uid/gid, and has a read-only root filesystem.

The XML requires 180 with 100rel, extracts RSeq and the original INVITE CSeq into
RAck, and learns Contact and the local Record-Route. It requires correlated
PRACK 200 before INVITE 200, followed by ACK and BYE/200. PRACK, ACK and BYE all
use the learned dialog target and local Route. Every receive has a bounded
timeout; SIPp has a 25-second global timeout and the Python subprocess has a
35-second bound.

Acceptance requires exactly eight created and successful calls, no failed calls
or outstanding SIPp calls, eight overlapping dialogs, one logical branch per
request, dynamic RAck equality, unchanged dialog identity, correct request
targets and routes, and the exact ordered labels `RELIABLE_180`, `PRACK_200`,
`INVITE_200`, `BYE_200` for every Call-ID. It uses SIPp's
[documented transaction matching and actions](https://github.com/SIPp/sipp/blob/v3.7.3/docs/scenarios/ownscenarios.rst)
and the [3.7.3 cumulative statistics fields](https://github.com/SIPp/sipp/blob/v3.7.3/docs/statistics.rst).
Missing trace packets, statistics, labels or calls fail the run. The host runner
also requires Asterisk 20.22.0, live `100rel=required`, and zero Asterisk channels
before and after SIPp. Its exit trap preserves evidence and removes only the
fresh project's containers, internal network and disposable volumes.

Evidence appears under ignored `artifacts/prack-sipp/run-*`: SIPp command,
messages, statistics, scenario labels, errors, JSON and JUnit results, independent
`peer.pcap`, endpoint/version/channel snapshots and container/cleanup logs.
The Python verdict covers the caller-side trace; the retained packet capture
supports independent downstream inspection. This is a signaling interoperability
gate for one backend and plain UDP, without media, forked early dialogs,
multiple reliable provisionals, load qualification or production-readiness claims.
