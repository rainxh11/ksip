# Android transfer media acceptance

Use the private copied Saylo suite with both transfer scenarios. The phone
hands its call to two SIP.js peers on the deployed KSIP access edge. Keep
phone logs, credentials and host changes in the ignored test copy. These
commands consume a read-only log in the Linux Docker development image.

```sh
docker run --rm --network none -v "$PWD/scripts:/scripts:ro" \
  -v "$LOG:/evidence.log:ro" -w /scripts ksip-dev:0.2.2 sh -ec '
    python3 -B -m unittest test_transfer_audit test_call_suite_audit test_transfer_media_audit
    python3 -B call_suite_audit.py /evidence.log
    python3 -B transfer_audit.py /evidence.log
    python3 -B transfer_media_audit.py /evidence.log'
```

The first log check requires the full six-scenario run. The other checks
require both transfers. A prior signaling pass cannot satisfy the added
media check. The supplemental check uses the signaling parser's current
phase and rejects missing, repeated, early or late measurement markers.

1. Before the final transfer confirmation the handset emits
   `E2E ARM TRANSFER` after the caller audio and mute checks. An attended
   call also needs a confirmed consultation with tested audio and mute.
2. The browser observer retains the established caller session and any
   established consultation. It samples inbound packet counters roughly
   every 200 ms during the transition. The sampling deadline is 45 s and
   no sampling interval can exceed 750 ms. The longest observed time
   between positive packet deltas includes polling time and may include
   intentional hold. It is a diagnostic, not a measurement of audible loss.
3. Once the handset leaves, both peers must be established with connected
   media. After 1.5 s settlement and the original 1.8 s audio check,
   measure three further consecutive 600 ms intervals. Each receiver
   needs at least ten packets, 300 ms decoded duration and 0.0001 growth
   in totalAudioEnergy in every interval.
4. Before the scenario passes, `E2E TRANSFER MEDIA` carries a bounded
   JSON result. The audit validates integers for both receiver series,
   sampling intervals, sample counts, initial target state and timing.
   Output contains counts and timing summaries only. Invalid input,
   incomplete signaling and failed media evidence produce exit 2.

The checks establish sustained audio after the handoff. They cannot
establish uninterrupted audio during intentional hold, identify a speaker,
or prove the contents of a REFER notification. The SIP markers record
direction, method, status and CSeq only. Report any UPDATE or crossed BYE
rejections separately.
