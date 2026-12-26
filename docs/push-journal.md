# Checking push journal capacity

KSIP writes a unique reservation before publishing a registration, wake
or cancellation to the gateway. The default limit is 4,096 unique IDs.
Restarting preserves these IDs. An administrator can inspect a stopped
writer's journal with [the offline audit](../scripts/push_journal_audit.py).
The tool prints aggregate counts only. It cannot establish delivery.

## Choosing a limit

Set `journal_max_ids` in the existing `[access.push]` section. The optional
integer accepts 4,096 through 1,048,576. For example, `journal_max_ids = 65536`
permits 65,536 reservations and at most 8,454,144 file bytes. Budget for
all binding changes, wakes and cancellations over the writer's lifetime.
Allow extra room for interrupted operations, new registrations and growth
during maintenance. A wake needs two available IDs and 142 bytes. The
matching cancel has dedicated space while the call is pending. Older
CRLF journals can hit the byte ceiling of 129 times the limit first.

Startup checks every record under an exclusive lock. The file format is
unchanged. Recovery reads one bounded record at a time and stores SHA-256
digests in an ordered index. Memory and startup time grow with history.
A duplicate, malformed record, incomplete tail or history above either
limit prevents startup. On startup and when pressure rises, the server
logs aggregate capacity at 80% and 95%, loss of wake capacity and writer
failure. The highest level reached is logged once per process. Counts
include queued reservations and separate cancellation holds. A temporary
hold can clear. Use the offline procedure to verify capacity at rest.

Drain and stop the writer before changing limits. Audit the original
file at the proposed limit and restart with the same file. Older servers
require the old configuration without `journal_max_ids` and can resume
only if the **current** file still fits both original limits. Keep the
larger-capacity binary available once either limit is exceeded. Restoring
a stale journal can cause duplicate push notifications.

## Procedure

1. Drain the edge and check the PBX for remaining calls before a planned
   shutdown. Use the original private journal directory or a consistent
   offline copy preserving ownership and permissions. Keep the directory
   at mode 0700 and file at 0600. The file and directory must share an
   owner. Never copy a live writer's file to bypass its lock.
2. Set `JOURNAL_DIR` to the absolute directory containing the journal.
   Run from a Linux Docker host at the repository root, replacing
   `push.journal` if the configured filename differs. Set `MAX_IDS` to the
   configured limit, or 4096 when the setting is absent.

   ```sh
   docker run --rm --network none --read-only --cap-drop ALL \
     --user "$(stat -c '%u:%g' "$JOURNAL_DIR")" \
     -v "$PWD/scripts/push_journal_audit.py:/audit.py:ro" \
     -v "$JOURNAL_DIR:/private:ro" \
     ksip-dev:0.2.2 python3 -B /audit.py --max-ids "$MAX_IDS" /private/push.journal
   ```

3. Check the exit status before using the output.

| Exit | Meaning |
|---|---|
| 0 | At least two entries and 142 bytes remain. Other resource limits can still prevent a call. |
| 1 | The file is unavailable, locked, unsafe or malformed, or the invocation is invalid. No counts are returned. Verify the mount, writer status, permissions and integrity. Preserve the original file. |
| 2 | Fewer than two entries or fewer than 142 bytes remain. Keep new push traffic off this writer until capacity is available. |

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
