# Conservative in-dialog UDP target refresh

A pinned UDP dialog may carry a re-INVITE in either direction without guest
redispatch. The host requires the established Call-ID, tags, exact source peer,
current Request-URI, its own single loose Route, a new in-dialog CSeq and one
valid Contact. The proposed Contact must retain the old Contact's host and port;
only UDP transport is accepted. The peer socket and routing generation are never
changed by the refresh. Concurrent re-INVITEs are rejected until the previous
final response is acknowledged. Retransmissions and CANCEL use the native
transaction paths.

Both Contact updates are staged until a matching 2xx with the expected dialog
tag and a Contact at the previously pinned peer authority. Invalid responses are
dropped without changing the dialog. Non-2xx and timeout preserve its old
contacts. A forwarded BYE marks the dialog terminating and suppresses target
updates; its successful response removes the dialog, so a later refresh response
cannot recreate it. A failed or timed-out BYE clears that mark.

This is a conservative subset: no DNS retargeting, authority/transport changes,
multiple Contacts, additional routes, general target-refresh methods, or live
interop claim. In a BYE race a refresh 2xx may be forwarded without applying
its Contact updates; a later ACK requiring the changed target is then dropped.
The path is fail-closed and requires further RFC/interoperability work.
