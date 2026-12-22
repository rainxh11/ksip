# Isolated browser interoperability lab

This lab uses a private Docker network and synthetic users 1001, 1002 and 1003.
Asterisk 20 authenticates each WebSocket registration and owns its connection
and registration state. Its `/ws` URI accepts only the KSIP address; browser
media can flow directly to Asterisk. No Docker ports are published. The runner
uses `http://localhost:3000` inside its own container and accesses KSIP at
`ws://172.29.91.10:8080/ws` or `wss://ksip.lab.invalid:8443/ws`.

An isolated initializer generates a short-lived CA, WSS certificate, separate
Asterisk DTLS key and three random passwords in disposable Docker volumes. The
runner receives only the CA and credentials; KSIP receives only its WSS key;
Asterisk receives its DTLS key and generated PJSIP configuration. No secret or
SIP authentication header belongs in the repository or captured evidence.

The fixed Asterisk hostname `pbx.lab.invalid` keeps generated SIP address hosts
valid for SIP.js; random digit-leading Docker hostnames can fail its parser.
Extension 2000 answers first, then waits two seconds before dialing Bob (1002).
Extension 2001 normally dials Bob; a test-only Asterisk database flag changes
the same destination to Carol (1003). These are distinct from SIP REFER tests.
The Asterisk source ACL is an additional lab boundary, not a production
authorization policy. The separate browser edge is an experimental fixed-target
bridge; these tests do not establish general SIP proxy or production readiness.

The browser client and test runner are maintained separately in `app/`. This
lab depends on the `ksip:browser` image and `artifacts/ws.wasm` built from the
matching browser-edge source. Run `sh lab/browser/run.sh` from the checkout;
override the image with `KSIP_BROWSER_IMAGE=ksip:browser-next` if needed. The
script runs basic WS/WSS, unauthorized WSS target, ordered second-leg answer,
forwarding, DND, and blind and attended REFER tests. It can also run `basic`,
`denial`, `baseline`, `forward-enabled`, `routing` (baseline then forwarding),
or `features` as its sole argument. It checks the Asterisk source ACL, verifies
the WSS CA and hostname, and cleans up containers and disposable volumes on
success or failure. Only fixed signaling summaries and test output are saved
under ignored `artifacts/browser/`; raw SIP messages and credentials are not.
The script makes that directory group-writable and gives the non-root runner
its owning group so artifact writes also work on Linux CI bind mounts.
