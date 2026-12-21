# Two-target routing in the UDP lab

The 0.1 WIT contract gives a component one relay destination. The test
component can select the primary destination or a named group by returning
a SIP URI. The application decides which URI to return using ordinary Rust.
The host authorizes the exact user and domain, requires a trusted peer,
and maps the logical name to a bounded set of socket addresses. These names
never go to a DNS resolver. Components cannot supply an arbitrary IP, port,
transport, URI parameter or listener. Omitting the group disables both names.

The group contains two endpoints in the same SIP domain. The serial service
permits a second branch only on an explicit 503 from the primary. A silent
primary could already have processed an INVITE, so a timeout does not authorize
a second attempt. The parallel service explicitly requests both branches
up front. Each must have a distinct branch ID. A retransmission reuses it.
Any accepted dialog must retain the identity of its peer, including when
an answer crosses a CANCEL. Routing policy never runs again on retransmission.

This is a narrow test of the native transaction engine. The lab endpoints
are static. Health-aware dispatch, arbitrary destination lists, dynamic
credentials and retries based on custom status policies need separate review.
The test matrix in STATUS.md tracks implementation and live verification.

See [RFC 3261 sections 16 and 17](https://www.rfc-editor.org/rfc/rfc3261.html#section-16)
and [RFC 6026](https://www.rfc-editor.org/rfc/rfc6026.html) for proxy response
processing, branch lifetimes and successful INVITE transactions.
