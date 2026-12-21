# Local routing fixture

Mount lab.toml and the chosen compiled component in the same read-only
directory as server.toml and router.wasm. Start KSIP with
`--config /lab/server.toml`. The fixed health URI remains native. Requests
to `sip:route@sip.lab.invalid` use the component. The lab has no relay
capability. Use only trusted, locally built components in this phase.

The closed format requires server, routing and application tables. Reject
duplicate and unknown keys, invalid UTF-8, configs over 64 KiB and missing
required settings. The numeric listener has a nonzero UDP port. Workers range
from 1 to 16 and queue capacity from 1 to 256. The component is a single
relative .wasm filename, a regular file up to 8 MiB, with no symlinks or
directory traversal. The optional allow_edits flag defaults to false.
Edits remain private to each invocation and cannot change protected headers.

Only the application table goes to the guest. The host's typed validation
implements the closed schema in application.schema.json. Use lowercase ASCII
DNS labels of 1 to 63 characters with no leading or trailing hyphens and a
total length of at most 253. Serialize as compact UTF-8 JSON. The lowercase
hex SHA-256 digest covers those bytes only. Both generation and state schema
start at 1. No host paths or worker settings cross the ABI.

This format supports one local lab deployment. General application schemas,
signed packages, named services and reload semantics are later gates.
