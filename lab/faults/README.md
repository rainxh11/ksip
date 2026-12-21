# Isolated signaling fault lab

Build `ksip:lab` and `artifacts/proxy.wasm` first. From the repository root on
a Docker host run `sh lab/faults/run.sh`. The script starts a dedicated internal
172.29.84.0/24 network, runs the probe, records logs, then tears the project down.
The probe binds the only configured trusted ingress at 172.29.84.20:5061. Real
SIPp UAS scenarios run at 172.29.84.11, and 172.29.84.12 records any unexpected
traffic to an unconfigured alternate. All messages use synthetic identities.

The checks cover a repeated ingress INVITE with one downstream branch, early
CANCEL held until a downstream 180, CANCEL/200 with ACK and BYE, and a silent
upstream producing 408 without an alternate branch. `artifacts/faults/` contains
packet captures, SIPp messages, client traces, JSON and JUnit results, and
container logs. Capture data are synthetic and ignored by Git. Each scenario has
a bounded timeout and a unique Call-ID and branch.

This does not prove fork aggregation, lost packet recovery, media, production
readiness, or the CANCEL race during a deliberately stalled guest invocation:
the proxy-lab component has no guest delay control. No external network or live
credentials are used. Network-level behavior must be confirmed by an actual
passing run; scenario definitions alone are not acceptance evidence.

The separate fork suite uses the same isolated subnet in its own Compose
project, so it must not run concurrently with the first suite. Build a
group-capable `ksip:lab` and `artifacts/proxy.wasm`, then run
`sh lab/faults/fork-run.sh`. Two controllable synthetic UDP peers release
responses on demand. The suite checks serial 403 without retry, serial 503
failover, distinct parallel branches and sibling CANCEL, crossed 2xx responses
with ACK and BYE for both dialogs, and aggregation after both negative finals.
Client traces, peer message histories, results and JUnit files are saved under
`artifacts/faults-fork/`. These are controlled peers, not Asterisk or SIPp.
