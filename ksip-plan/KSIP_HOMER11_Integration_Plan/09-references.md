# 09 — References, version qualification and design decisions

Sources consulted for this specification (December 2026). Exact release behavior must be validated against chosen pinned tag rather than copying current main branch.

| Source | Use |
|---|---|
| [HOMER 11 official documentation](https://sipcapture.github.io/homer/) | Architecture, ingestion, storage, API, search, security, retention and scaling. |
| [HOMER repository](https://github.com/sipcapture/homer) and [releases](https://github.com/sipcapture/homer/releases) | Qualify actual 11.x release/image and license. |
| [HOMER 11 README](https://github.com/sipcapture/homer/blob/homer11/README.md) | All-in-one architecture, ingest transports, storage and example paths. |
| [HOMER 11 config example](https://github.com/sipcapture/homer/blob/homer11/examples/homer.json) | Actual config keys and explicit listener configuration; not automatically compatible across releases. |
| [HOMER 11 Docker recipes](https://github.com/sipcapture/homer11-docker) | Deployment examples; some labeled technology preview; use tested tagged release. |
| [Installation discussion](https://github.com/sipcapture/homer/discussions/650) | HEP sender integration, Asterisk, Compose, example ingest/UI ports. |
| [HOMER dashboard URL search](https://sipcapture.github.io/homer/SEARCH_URL/) | Flat Call-ID/time deep links and v4 search API; mapping qualification. |
| [HEP ecosystem](https://github.com/sipcapture/awesome-hep) | Agent and protocol links. |
| [HEP generic wire definitions](https://github.com/sipcapture/hep-erlang) | HEP3 header/chunks, field widths, generic IDs and type codes. |
| [HEP Wireshark dissector](https://github.com/sipcapture/hep-wireshark) | Independent decoder reference and correlation/extension verification. |
| [Asterisk hep.conf sample](https://github.com/asterisk/asterisk/blob/master/configs/samples/hep.conf.sample) | HEP capture address, ID, authentication, UUID choice; validate against pinned Asterisk version. |
| [Heplify](https://github.com/sipcapture/heplify) | Optional external capture source; not required for native KSIP capture. |
| [OpenTelemetry OTLP specification](https://opentelemetry.io/docs/specs/otlp/) | Standard gRPC/HTTP transport ports and format. |
| [Collector configuration](https://opentelemetry.io/docs/collector/configuration/) | Receiver, processor, exporter and service pipelines. |
| [Kamailio siptrace](https://www.kamailio.org/docs/modules/stable/modules/siptrace.html) | Original SIP tracing responsibility. |
| [Kamailio sipcapture](https://www.kamailio.org/docs/modules/stable/modules/sipcapture.html) | Original capture-server responsibility. |

Related earlier local plan: KSIP_Module_Replacement_Plan.zip, particularly architecture, module catalog, deferred transactions, configuration/reload, test plan and operations. This addendum extends them and does not edit or replace that archive.

## Open decisions to record

| Decision | Proposed default | Qualification requirement |
|---|---|---|
| HOMER tag/config/storage | Separate all-in-one 11.x, pinned digest | Actual release/ports/config/auth/retention and licensing. |
| Export transport | TCP baseline, UDP interoperability, TLS production trusted network | Test pinned ingest behavior; explicit nonconflicting ports. |
| Frame oversize | Drop capture, no SIP mutation | Boundary tests and metrics. |
| Queue overflow | Drop newest | Measured limits; optional drop-oldest proof. |
| SIP capture privacy | Disabled by default, sanitized on enable, body stripped | Threat model, secret sentinel tests, authorized rollout. |
| Tenant isolation | Trusted operator-only or separate deployment | Negative access tests against actual API/RBAC. |
| Correlation | Standard Call-ID in HEP; native trace/operation IDs separate | Asterisk/collector mapping, alias and deferred edge tests. |
| Extension chunks | None beyond validated standard fields | Pinned decoder evidence, independent test. |
| RTCP | Optional Asterisk/relay source | Payload representation and UI metrics verification. |
| Trace store | OTel Collector + independent backend | Pipeline, auth, query and overhead tests. |
| Disk spooling | None in initial HEP exporter | Explicit separate durability design if required. |
| SDK scope | No language-specific SDK additions | User approval needed for SDK work outside this plan. |
| UI integration | Upstream UI + authorized deep link | License review for future embedding; no clone. |

The architecture and configuration keys are proposals. Neither this plan's HEP encoder nor Docker lab has been implemented or run here; verify with independent decoding, actual HOMER release, Asterisk and SIPp. Do not infer production readiness from documentation or ZIP integrity alone.
