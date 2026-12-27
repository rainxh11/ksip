# Serving WebSocket and HTTP traffic with ntex

## Decision

Use [ntex](https://github.com/ntex-rs/ntex) 4.13.4 with the Tokio runtime.
The native SIP listener previously allocated a thread and a wake descriptor
for each accepted connection. It now runs one event loop per listener with
up to 64 tasks, including handshakes. Each flow owns its TLS state, ntex
codec and 16-message output queue. Incoming frames and ready writes compete
on the same task. After 16 iterations the task yields to other connections.
A failed write ends the flow without replay.

The access profile waits on its event queue instead of sleeping after
each batch. A WebSocket response can wake the owner immediately. The
first event still counts against the next 32-event budget. A five
millisecond timeout preserves the existing checks for UDP, timers and
other work when the browser is quiet. The [before and after measurements](../../benchmarks/asbc/access/README.md#listener-comparison)
include a separate HTTP test and a fixed-rate SIPp trial.

The [native listener](../../crates/ws-edge/src/native.rs) and the
[fixed-upstream lab bridge](../../crates/ws-edge/src/standalone.rs) share
a bounded ntex decoder for the opening request. Tungstenite still parses
the upgrade and creates the response so the existing key validation,
protocol errors and rejection counters remain meaningful. Each listener
applies its own Origin policy. Only the native listener can trust the
configured TLS proxy. ntex handles socket I/O, rustls and WebSocket frames.

## Limits and lifetime

- The handshake has a three-second deadline. A stalled handshake holds
  one slot. Shutdown cancels pending work and waits for the tasks to finish.
- Frames and assembled messages are limited to 65,535 bytes each. Fragmented
  text can split a UTF-8 character. Ping and pong do not enter the SIP parser.
  Each fragment and control frame counts toward the 100-frame per second
  budget. Peers that fragment heavily can hit it sooner.
- The native listener validates outbound SIP before enqueue. A successful
  enqueue only confirms admission. Capture observes the completed write.
  Connection teardown clears liveness even when the event queue is full.
- Routing, dialog and transaction ownership stay in the existing SIP
  engines. The [transaction budget](ws-access-load.md) is independent
  of the number of accepted sockets.

## HTTP

The optional [operator endpoint](ws-feature-events.md) accepts one request
per loopback connection. The decoder checks length and duplicate framing
before dispatch. At most 32 clients can be active. A bounded channel hands
validated operations to the SIP owner, which answers on a one-shot channel.
A slow HTTP client must not block SIP or other clients.

The [metrics listener](../../crates/observe/src/service/metrics_http.rs)
runs an ntex HTTP worker independently of the exporter. It only starts when
configured. It limits connections to 64, disables keep-alive and serves
Prometheus text on `GET /metrics`. Outbound OTLP, policy HTTP clients and
SIP over plain UDP or TCP are outside this change.

## Verification

Run the WebSocket crate tests and the ignored ringing hold in Linux Docker
through Forge. Exercise the compiled routing policies with the
[access harness](../../benchmarks/asbc/access/README.md) and check the
[telemetry stack](../../lab/telemetry/README.md) with scraping enabled.
Compare thread counts, memory, latency and completed SIP dialogs separately.
A fixed offer rate alone cannot establish the maximum capacity.
