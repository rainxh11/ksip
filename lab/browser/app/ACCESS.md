# SIP.js access-profile lab

This opt-in browser phase exercises three synthetic SIP.js identities through a configured KSIP WSS access endpoint. It checks registration, an answered call with media and mute/unmute in both directions, teardown, blind REFER and attended REFER with Replaces, transfer completion and transferred audio. It sends Saylo web-client-style `X-authorization-jwt` and `X-environment` on REGISTER and initial INVITE, and uses SIP.js 0.21.2, matching the inspected Saylo web client. It does not run the Saylo app, mobile stack, or backend, and does not prove full Saylo compatibility or production readiness.

Use only an authorized isolated synthetic lab. The WSS endpoint must resolve and route from the browser container, have a certificate signed by the supplied CA, and route three distinct registered identities to each other. Media must flow between the browser peers; transfer must be supported by the configured upstream. The test does not start KSIP, an identity service, or a PBX. An endpoint backed by another proxy is not KSIP acceptance evidence.

Create a private directory outside the repository or under `.cache/saylo-e2e` with `profile.json` and `ca.crt`. The browser container's non-root user must be able to read both. Never commit these files or place them in Docker build contexts. Use only synthetic test identities and tokens:

```json
{
  "server": "wss://ksip.example.invalid:8443/ws",
  "domain": "sip.example.invalid",
  "environment": "test",
  "identities": {
    "alice": { "user": "1001", "password": "synthetic-password-a", "token": "synthetic-token-a" },
    "bob": { "user": "1002", "password": "synthetic-password-b", "token": "synthetic-token-b" },
    "carol": { "user": "1003", "password": "synthetic-password-c", "token": "synthetic-token-c" }
  }
}
```

From a Linux Docker host, build and run, replacing the paths and network with the isolated lab's values. Mount the same private directory at both paths: `ca.crt` is imported into the temporary Chromium trust store; `profile.json` is read by the test runner. The output directory must be writable by the container's `pwuser` user.

```sh
docker build -f lab/browser/app/Dockerfile -t ksip-browser-access:local .
docker run --rm --shm-size=1g --network KSIP_LAB_NETWORK \
  -e KSIP_BROWSER_PHASE=access \
  -v /absolute/private/profile:/run/access-profile:ro \
  -v /absolute/private/profile:/run/browser-secrets:ro \
  -v /absolute/private/results:/artifacts \
  ksip-browser-access:local
```

The process exits nonzero on any failed or timed-out scenario. `browser-access-results.json` contains sanitized case statuses; `browser-access-*-signals.json` contains only method/status, direction, timing and boolean header/transfer classifications, never SIP payloads, tokens or SDP. Stage files identify the last completed stage. Artifacts may still disclose traffic patterns, so retain them only in private lab storage. Failure output intentionally omits Playwright details that could contain credentials. The lab has no automatic retry: inspect the stage and system-side sanitized diagnostics before rerunning.
