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
A SIPp UAC also sends an INVITE for user 111. Peer B returns 407 first,
then peer A returns 401. Both peers require independent branch ACKs.
SIPp checks the selected To tag and both challenges in the 401. The probe
checks exact header values and occurrence counts in SIPp's message trace.
A second SIPp UAC calls user 110. Both serial peers reply 503 with a
Retry-After and a branch-specific marker. Each must see one logical
attempt and a matching ACK. The caller must receive a single 500 with
the first branch's tag and neither downstream field.
A third SIPp UAC calls user 112 with the optional redirect group enabled.
The primary issues a 302 with one authorized Contact. The alternate must see
the new target on a distinct branch, without the primary's marker. Each peer
must see its own ACK. Only the alternate's 486 reaches the caller.
Client traces, peer message histories, results and JUnit files are saved
under `artifacts/faults-fork/`. These controlled UDP destinations do not
exercise PBX credential validation.

### Forked challenge and unavailable destination wire checks

Use the same guest and an extracted Alpine server binary. Run from the
repository root on a Linux Docker host with `ksip-dev:0.2.2` available.

```sh
set -eu
work=$(mktemp -d)
container=$(docker create "${KSIP_IMAGE:-ksip:lab}")
trap 'docker rm "$container" >/dev/null; rm -f "$work/ksip"; rmdir "$work"' EXIT
docker cp "$container:/usr/local/bin/ksip" "$work/ksip"
docker run --rm --network none --read-only --tmpfs /tmp \
  -v "$work:/binary:ro" -v "$PWD/scripts:/workspace/scripts:ro" \
  -v "$PWD/artifacts/proxy.wasm:/workspace/artifacts/proxy.wasm:ro" -w /workspace \
  ksip-dev:0.2.2 timeout 65 python3 -Bu scripts/fork_challenge_wire.py \
    /binary/ksip /workspace/artifacts/proxy.wasm
docker run --rm --network none --read-only --tmpfs /tmp \
  -v "$work:/binary:ro" -v "$PWD/scripts:/workspace/scripts:ro" \
  -v "$PWD/artifacts:/workspace/artifacts:ro" -w /workspace \
  ksip-dev:0.2.2 timeout 90 python3 -Bu scripts/redirect_wire.py \
    /binary/ksip /workspace/artifacts/proxy.wasm
docker run --rm --network none --read-only --tmpfs /tmp \
  -v "$work:/binary:ro" -v "$PWD/scripts:/workspace/scripts:ro" \
  -v "$PWD/artifacts/proxy.wasm:/workspace/artifacts/proxy.wasm:ro" -w /workspace \
  ksip-dev:0.2.2 timeout 100 python3 -Bu scripts/upstream_unavailable_wire.py \
    /binary/ksip /workspace/artifacts/proxy.wasm
```

The redirect driver requires a current proxy guest. For C# replace
`proxy.wasm` with `csharp-proxy.wasm`, append `--csharp` and allow 210 seconds.
Both profiles must reject the same guest target if the domain is absent.

The seven challenge cases check both response orders, 407 versus 404, redirect
and 6xx priority, repeated fields on two 407s and a combined header
overflow. The caller verifies duplicate and timed final replay and
stops retransmission with ACK. Both downstream ACKs are checked.

The second script adds eight cases for a single unavailable destination,
parallel 503/503 and 503/504 in both arrival orders, and serial 503
followed by 503, 504 or 200. It checks that the caller gets a clean
500 only when appropriate and that duplicate 503s receive branch ACKs
without triggering extra attempts. The serial success case checks the
winning Contact. The separate Compose serial-retry case exercises ACK
and BYE for the established dialog.
