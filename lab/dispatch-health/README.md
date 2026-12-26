# Dispatcher health lab

Synthetic isolated UDP DNS and SIP responders exercise correlated OPTIONS probes and routing across two private targets. With a freshly built `ksip:dispatch` DNS-enabled image and `artifacts/proxy.wasm`, run `sh lab/dispatch-health/run.sh` from the repository root. The lab asserts selection of A, selection of B after A stops, selection of A after recovery, and 503 when neither target is healthy. The fixture does not test Asterisk, media, production operation, or live administrative drain; no admin control channel is implemented.
