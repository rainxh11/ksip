# KSIP admission experiment

## Mode

One controlled comparison within the replacement software factory. The
implementation backlog continues independently. No image-size optimization.

## Goal and metric

Maximize passing real-process UDP overload checks, an exact score from 0 to 2.
One point each for overload with recovery and ongoing transaction handling
under overload. Keep only a strict improvement with both checks passing.
Do not change the traffic, weaken assertions, disable routing or replay SIP.

## Eval

Run `sh /gates/gate.sh REV` in the Linux KSIP dev image with the two
committed admission Python checks and proxy.wasm in /gates, and a clean
archive of the revision under /gates/REV. Mount these inputs read-only.
Use the populated dependency cache, isolated target storage per revision,
no external network, 25 seconds per wire check and Forge 0.2.2.
The final line reports passes=N. Build or fixture errors invalidate the run.
No external tracking, secrets or integrations are used.

## Termination

Baseline 7c64309 and one candidate 482fdcf only. Do not tune on the result.
