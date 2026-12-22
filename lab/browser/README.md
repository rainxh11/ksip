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

Extension 2000 answers first, then waits two seconds before dialing Bob (1002).
Extension 2001 normally dials Bob; a test-only Asterisk database flag changes
the same destination to Carol (1003). These are distinct from SIP REFER tests.
The Asterisk source ACL is an additional lab boundary, not a production
authorization policy. The separate browser edge is an experimental fixed-target
bridge; these tests do not establish general SIP proxy or production readiness.

The browser client and test runner are maintained separately in `app/`. This
lab depends on the `ksip:browser` image and `artifacts/ws.wasm` built from the
matching browser-edge source. The full automated run and its limitations are
documented as the browser and bridge implementations are integrated.
