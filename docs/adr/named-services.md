# Named service adapter grants

Status: phase 6 foundation; config validation does not execute network I/O.

A fixed single-proxy deployment may opt in to the `[services]` table with
exactly `rest`, `postgres` and `mariadb` socket addresses. Each is a distinct,
nonzero RFC 1918 IPv4 unicast socket; addresses with a final octet of 0 or 255
are conservatively rejected. They cannot overlap configured SIP endpoints or
listeners. Host-only values do not enter the guest configuration snapshot.
Registrar, C# clock, guest edits and proxy groups are incompatible with this
profile. Signed reload is allowed only with fallback disabled and the signed
manifest field `service_profile = "route-lookups-v1"`. The startup adapter
addresses remain fixed; the manifest cannot add or change them. The only guest service names are `route-rest`,
`route-postgres`, and `route-mariadb`; arbitrary guest URLs, sockets, SQL and
credentials are not granted by this table.

Each address represents a typed, bounded HTTP lookup adapter. PostgreSQL and
MariaDB servers live outside KSIP behind their named adapters; credentials and
SQL remain in those adapters, not in the guest, KSIP configuration or logs. A
future broker must independently enforce per-request input/output limits,
deadlines, quotas, cancellation and revision checks. An ambiguous external
effect must not be blindly retried. This config slice does not prove adapter
availability, database connectivity, retries or phase 6 acceptance.
