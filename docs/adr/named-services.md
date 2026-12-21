# Named service adapter grants

A fixed single-proxy deployment may opt in to the `[services]` table with
exactly `rest`, `postgres` and `mariadb` socket addresses. Each is a distinct,
nonzero RFC 1918 IPv4 unicast socket; addresses with a final octet of 0 or 255
are conservatively rejected. They cannot overlap configured SIP endpoints or
listeners. Host-only values do not enter the guest configuration snapshot.
Registrar, C# clock, guest edits and proxy groups are incompatible with this
profile. Signed reload is allowed only with fallback disabled and the signed
manifest field `service_profile = "route-lookups-v1"`. The startup adapter
addresses remain fixed. The manifest cannot add or change them. The only guest
service names are `route-rest`, `route-postgres` and `route-mariadb`.

Each address represents a typed, bounded HTTP lookup adapter. PostgreSQL and
MariaDB servers live behind their named adapters. These adapters hold the
database credentials and issue parameterized SELECTs using read-only roles.
This keeps database drivers out of the proxy and preserves the existing HTTP
operation in the versioned WIT contract. KSIP has no general SQL interface.

## Request lifetime

Only the trusted initial INVITE can start a lookup. The guest proposes
`GET /route/<user>` with 1 to 16 decimal digits, no custom headers or body,
and at most 256 bytes of continuation data. The host checks the user against
the original request URI and resolves the service through the startup grants.
The transaction owner advances the revision before submitting work. Its
operation ID combines the generation, transaction ID and pending revision.

Four dedicated workers perform blocking I/O outside the SIP loop. There are
16 queue slots and a limit of 20 outstanding operations. The guest deadline
is capped at two seconds and the transaction deadline takes precedence.
The broker accepts a bounded HTTP/1.1 200 response with one explicit length
and at most 1 KiB of body. It does not follow redirects, decode compressed
or chunked data, or retry a failed connection or request. This lab uses
plaintext HTTP on a private Docker network.

The original generation remains leased during the wait. A completion has to
match the transaction, revision, generation, operation ID, original user and
continuation. The host advances the revision again and invokes `on-event` in
a fresh Wasmtime store. Chained suspensions and fallback after submission are
disabled. The resulting destination still has to pass native relay checks.

Cancellation invalidates the pending revision. A GET already in flight may
reach the adapter. A late result cannot authorize forwarding. Expiry produces
a native 504. The state is in memory and has no durability across restarts.
Read-only lookups do not demonstrate safe recovery for external writes.
