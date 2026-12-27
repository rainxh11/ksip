# HEP load laboratory

This isolated synthetic laboratory runs real SIPp UAC/UAS stateful INVITE,
ACK and BYE calls through the existing proxy component. The server has a fixed
loopback address and a trusted synthetic caller; the network is disabled.
The independent TCP receiver validates HEP frame boundaries and capture IDs.
It deliberately retains no SIP payloads. It is not a HOMER storage or Asterisk
interoperability test.

Scope: compare disabled capture, full TCP capture, 10% call sampling, a TCP
receiver that accepts but stops reading, and a refused TCP endpoint. Queue
capacity is 64 records / 131072 bytes and age is 100 ms. The healthy run changes
capture IDs 1001/1002 using SIGUSR2 three times while calls are in progress.
The optional recovery probe restarts a healthy sink after slow/outage traffic.
All IDs, endpoints and messages are synthetic. Output is under ignored `out/`.
The receiver temporarily groups synthetic Call-IDs in memory to count frames per
call; it writes only aggregate counts and does not retain SIP payloads or IDs.

## Run on a Linux Docker host from the repository root

The existing `artifacts/proxy.wasm` must be the validated proxy-lab guest and
`ksip-homer-sipp:3.7.3` must already exist (its Dockerfile is
`lab/prack-sipp/Dockerfile`). Build the server from the intended checkout:

```sh
docker build -f Dockerfile -t ksip:observe-load .
mkdir -p lab/observe-load/out .cache/observe-load
id=$(docker create ksip:observe-load)
docker cp "$id:/usr/local/bin/ksip" .cache/observe-load/ksip
docker rm "$id"
docker run --rm --network none --entrypoint python3 \
  -v "$PWD/lab/observe-load:/lab" \
  -v "$PWD/lab/observe-load/server.toml:/config/server.toml:ro" \
  -v "$PWD/artifacts/proxy.wasm:/config/router.wasm:ro" \
  -v "$PWD/.cache/observe-load/ksip:/binary/ksip:ro" \
  ksip-homer-sipp:3.7.3 /lab/run.py
docker run --rm --network none --entrypoint python3 \
  -v "$PWD/lab/observe-load:/lab" \
  -v "$PWD/lab/observe-load/server.toml:/config/server.toml:ro" \
  -v "$PWD/artifacts/proxy.wasm:/config/router.wasm:ro" \
  -v "$PWD/.cache/observe-load/ksip:/binary/ksip:ro" \
  ksip-homer-sipp:3.7.3 /lab/run.py \
  --calls 100 --rate 10 --repeats 1 --modes slow outage --recovery --label recovery-
docker run --rm --network none --entrypoint python3 \
  -v "$PWD/lab/observe-load:/lab" ksip-homer-sipp:3.7.3 /lab/verify.py
docker image rm ksip:observe-load
```

Defaults offer 650 calls at 10 calls/s per run, two runs per mode, with no
separate warm-up period. SIPp records every measured INVITE-to-final-200 RTT;
nearest-rank percentiles, process CPU, sampled RSS/queue peaks, raw SIPp
statistics and HEP counters are written per run. CPU is process CPU time / wall
time, expressed as a percentage of one logical CPU. SIPp reports call outcomes;
the receiver counts decoded complete frames, not persisted/searchable records.
Post-load counters should satisfy `attempted = filtered + invalid + oversize +
quota + busy + admitted` and `admitted = sent + expired + unavailable +
uncertain + revoked + retained`. TCP `sent` means a successful local write,
not receipt. Sampling coherence, timers, storage aging and full H1/H3 gates
require additional tests. RSS and queue peaks are sampled at 0.5 s intervals,
so short spikes can be missed. No unloaded binary without observability hooks is
measured; disabled capture is the comparison baseline, not proof of its cost.

For a separate warm-up and recovery after the full slow/outage workload, use
`--warmup 50 --calls 650 --rate 10 --repeats 2 --recovery --label measured-`.
Verify just these results with `/lab/verify.py 'measured-*'`. The verifier
requires at least 60 seconds of measured elapsed time and checks that every
captured call has the 11 observations in this particular synthetic call flow.
That count is not a general SIP invariant. Warm-up and measured calls use
separate SIPp processes; their counters are separated after a one-second drain.
The 60-second elapsed interval does not independently prove stationary load.

Record source revision and uncommitted candidate changes, image IDs, component
hash, host capacity, command, outputs and all skipped checks in the report.
