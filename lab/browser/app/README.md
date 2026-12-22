# KSIP browser lab phone

This isolated React/TypeScript phone uses SIP.js and is meant for the synthetic
lab, not production. Build it from the repository root using Linux Docker:

```sh
docker build -f lab/browser/app/Dockerfile -t ksip-browser-app:0.1 .
```

The default entrypoint imports the lab CA into an ephemeral Chromium NSS trust
store and runs pinned Playwright/Chromium with a generated audio tone. The lab
mounts `/run/browser-secrets/{alice,bob,carol,ca.crt}` read-only and `/artifacts`
writable. Passwords are entered into the browser directly and never included
in test reports, signaling summaries, screenshots, Playwright traces or video.
The app disables SIP.js configuration and built-in logging. Credentials remain
in the browser process as needed for SIP authentication.

The `KSIP_BROWSER_PHASE=basic` phase exercises separate WS and WSS
registrations, a 1001-to-1002 call, real WebRTC audio in both directions,
one-way mute/unmute observed at the remote receiver, SIP signaling order and
teardown. The WSS run verifies the lab CA and hostname; it does not globally
disable certificate validation. Each phase fails if the network or credentials
are missing; fixtures and a Chromium microphone smoke test alone do not prove a
real call. The `denial`, `baseline`, `forward-enabled`, and `features` phases
exercise unauthorized routing, Asterisk's answered second leg, an externally
enabled forward, DND with failure ACKs and a recovery call, and unattended and
attended REFER transfers with bidirectional audio. The surrounding lab owns the
forwarding toggle and checks that denial produces no upstream INVITE. These
phases passed as separate live runs in the isolated synthetic lab; they are not
evidence of production readiness. Diagnostic traces contain fixed event codes,
message types and structural booleans, never SIP payloads. Playwright v1.56.1
and its browser image are pinned by digest; Ubuntu package availability is not
snapshot-pinned.

For manual use in an isolated network, override the entrypoint with `npm run
dev` and publish port 3000 only as explicitly needed. Enter lab credentials
manually; the app has no embedded or persisted passwords. Connect the supplied
WebSocket endpoint, select a call, and use the call controls.
