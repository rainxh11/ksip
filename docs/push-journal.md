# Checking push journal capacity

KSIP writes a unique reservation before publishing a registration, wake
or cancellation to the gateway. The file has a hard limit of 4,096 IDs.
Restarting preserves these IDs. An administrator can inspect a stopped
writer's journal with [the offline audit](../scripts/push_journal_audit.py).
The tool prints aggregate counts only. It cannot establish delivery.

## Procedure

1. Drain the edge and check the PBX for remaining calls before a planned
   shutdown. Use the original private journal directory or a consistent
   offline copy preserving ownership and permissions. Keep the directory
   at mode 0700 and file at 0600. The file and directory must share an
   owner. Never copy a live writer's file to bypass its lock.
2. Set `JOURNAL_DIR` to the absolute directory containing the journal.
   Run from a Linux Docker host at the repository root, replacing
   `push.journal` if the configured filename differs.

   ```sh
   docker run --rm --network none --read-only --cap-drop ALL \
     --user "$(stat -c '%u:%g' "$JOURNAL_DIR")" \
     -v "$PWD/scripts/push_journal_audit.py:/audit.py:ro" \
     -v "$JOURNAL_DIR:/private:ro" \
     ksip-dev:0.2.2 python3 -B /audit.py /private/push.journal
   ```

3. Check the exit status before using the output.

| Exit | Meaning |
|---|---|
| 0 | At least two physical entries remain. Other resource limits can still prevent a call. |
| 1 | The file is unavailable, locked, unsafe or malformed, or the invocation is invalid. No counts are returned. Verify the mount, writer status, permissions and integrity. Preserve the original file. |
| 2 | Zero or one entries remain. There is insufficient room for a new wake and its matching cancellation. Keep new push traffic off this writer. |

`records` counts unique reservations. `remaining` is the physical budget
at rest. `wake` and `cancel` count exact native effect IDs, and `paired`
counts fingerprints present in both sets. `wake_only` and `cancel_only`
count unmatched IDs. `other` includes binding operations and any IDs
outside the native wake and cancellation formats.

## Reconciling an incident

An unmatched wake can mean a pre-send failure, a lost reply or an
interruption between operations. Even a pair cannot prove the handset
stopped ringing. Check the PBX call outcome and the provider's authorized
delivery records before classifying the incident. Keep uncertain effects
reserved. Never truncate, rotate away, merge or replay this file to
restore capacity. There is no automated provider reconciliation or safe
ID retirement yet. Treat capacity exhaustion as an operational blocker.

The [wire lab](../lab/parking/README.md) checks both capacity boundaries,
restart behavior and lock compatibility with the real writer. The
[access decision](adr/upstream-access.md#push-results-while-a-phone-is-offline)
describes the caller-visible outcomes.
