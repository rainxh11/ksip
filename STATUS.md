# KSIP implementation and acceptance

## 2026-12-27 · Two-stage website image

| Area | Owner | Source | Local acceptance |
| --- | --- | ---: | ---: |
| Bun static build | Codex | 100% | 100% |
| Caddy Alpine and Compose | Codex | 100% | 100% |
| **Website container total** | | **2/2 · 100%** | **2/2 · 100%** |

The [website image](wesbite/Dockerfile) uses Bun 1.4.2 for checks, build
and tests. The only filesystem layer added to Caddy 2.11.9 Alpine is the
7.61 MB static site. Caddy ran as UID 65534 with no Bun, Node or source
checkout in the final image.

- `docker compose -p ksip-website -f wesbite/compose.yaml up --build -d`
  and `docker build -f wesbite/Dockerfile --build-arg KSIP_SITE_URL=https://ksip-tan.vercel.app -t ksip-website:origin-check .`
  both exited 0. Each built 124 pages, reported no Astro diagnostics and
  passed 16/16 tests.
- The in-container HTTP checks exited 0. Caddy responses matched the files
  byte for byte for all 290 portable files and all 291 files with the
  sitemap. Both builds served 123 Markdown copies. Six missing or private
  paths returned 404 in each build.
- The [Chromium checks](wesbite/README.md#browser-checks) against Caddy
  exited 0. Desktop and mobile navigation, all five SDK examples, search
  and guides with JavaScript disabled passed without page or HTTP errors.
- The [build-stage preview](wesbite/README.md#build-and-export) exited 0
  and served the homepage over HTTP. The scheduled Terra inspection of
  local Docker resources found no eligible removals and recovered 0 bytes.

The default Compose preview now requires a rebuild for source changes.
Vercel deployment and SIP acceptance gates are unchanged.

## 2026-12-27 · Bun and the KSIP production website

| Area | Owner | Source | Acceptance |
| --- | --- | ---: | ---: |
| Frozen Bun install, static build and preview | Codex | 100% | 100% |
| Vercel deployment and public route checks | Codex | 100% | 100% |
| **Website total** | | **2/2 · 100%** | **2/2 · 100%** |

The original upload from `wesbite` omitted the repository README and
shared assets. The [deploy command](wesbite/README.md#deploy-on-vercel)
now uses the existing project link and sends the public build inputs from
the repository root. Production serves the static output at
[ksip-tan.vercel.app](https://ksip-tan.vercel.app/).

- `docker build -f wesbite/Dockerfile --target static --build-arg KSIP_SITE_URL=https://ksip-tan.vercel.app --output type=local,dest=.cache/ksip-website/production-bun .`
  exited 0. Bun 1.4.2 installed the frozen lockfile. Astro reported zero
  errors, warnings or hints across 27 files. All 16 tests passed. The
  build without an origin also passed 16/16.
- `bun run --cwd wesbite deploy --dry --yes --json` exited 0. The 183
  files included all 120 linked guide sources and both logos. The upload
  check found no unexpected files. `bun run --cwd wesbite deploy --yes --logs`
  and `vercel inspect https://ksip-tan.vercel.app --cwd wesbite --logs`
  exited 0. The production build ran `bun --bun astro build` and generated
  124 pages.
- The Linux Docker HTTP check exited 0. All 124 sitemap URLs returned 200
  without credentials and had matching canonical links and the LLM index
  link. All 123 Markdown copies returned 200 with the Markdown content
  type and a heading. The [Chromium checks](wesbite/README.md#browser-checks) exited 0
  against the local static export and production, including mobile search,
  all five SDKs and guides without JavaScript.
- `docker compose -p ksip-website -f wesbite/compose.yaml up --build -d`
  exited 0. The local preview returned 200 on port 4321.
- The scheduled Terra check of the local Docker engine exited 0. It found
  no confirmed disposable resources and recovered 0 bytes.

Future CLI releases should use the linked folder's deploy command. This
verification covers the website only. SIP acceptance gates are unchanged.

## 2026-12-27 · App bar link

| Area | Owner | Source | Local acceptance |
| --- | --- | ---: | ---: |
| Shared navigation and total | Codex | 100% | 100% |

The shared menu links to `/llms.txt` after Benchmarks. The footer link remains.
`docker build -f wesbite/Dockerfile --target static --output type=local,dest=.cache/ksip-website/portable-dist .`
exited 0 with 16/16 tests passing. All 124 exported headers contained the link.
The Linux Docker Chromium check exited 0 on home and docs at seven widths
from 320 to 1440 pixels. Both mobile and desktop clicks opened the KSIP index.
The portable archive was refreshed. Public deployment remains unverified.

## 2026-12-27 · Static website and machine-readable guides

| Area | Owner | Source | Local acceptance |
| --- | --- | ---: | ---: |
| Guide introductions, headings, tables and FAQs | Codex | 100% | 100% |
| Crawler policy, JSON-LD, Markdown and discovery checks | Codex and Terra | 100% | 100% |
| Static export and Vercel build commands | Codex | 100% | 100% |
| **Website changes** | | **3/3 · 100%** | **3/3 · 100%** |

The six primary guide introductions changed in `c61fb27`. The [static
build](wesbite/README.md) in `f35257b` reads the linked, public Markdown
from a repository checkout. Article, Organization and Product data appear
on all 123 documentation pages. The 16 primary guides also expose 22
visible questions and answers as FAQPage data. The export includes 105
semantic tables, a 460-entry search index and 123 Markdown copies.

- `docker build -f wesbite/Dockerfile --target static --output type=local,dest=.cache/ksip-website/dist .`
  exited 0. Repeating with `--build-arg VERCEL_PROJECT_PRODUCTION_URL=ksip-static.example.org`
  and a separate destination also exited 0. Both runs checked 27 files
  with zero errors, warnings or hints, built 124 HTML pages and passed
  16/16 tests. Checks cover the sitemap and canonical URLs when configured,
  the relative-link fallback, every Markdown destination and heading order.
  Four links with multiline labels failed an earlier inspection and now
  resolve. All 545 internal Markdown links passed.
- `npm ci --prefix wesbite --no-audit --no-fund` and
  `npm --prefix wesbite run build` exited 0 from the repository root
  inside the Linux KSIP website image. Only the static output is published
  by [the Vercel configuration](vercel.json).
- The [browser checks](wesbite/README.md#browser-checks) exited 0 against
  a plain file server on isolated loopback. Chromium read the overview,
  policy guide, routing API, FAQ data and tables with JavaScript disabled.
  The interactive desktop and mobile checks passed. The temporary host
  was removed. The portable archive passed integrity checks for 290 files.
- `docker compose -p ksip-website -f wesbite/compose.yaml up -d --no-build`
  exited 0 after the image rebuild. Seven development routes returned
  HTTP 200. The scheduled Terra cleanup found no safe removal candidates
  and recovered 0 bytes.

Public deployment, crawler visits and search inclusion remain unverified.
After deployment, check the public origin and crawler access. The static
website requires no runtime application server. SIP gates are unchanged.

## 2026-12-27 · Website documentation and interface

| Area | Owner | Source | Acceptance |
| --- | --- | ---: | ---: |
| Homepage, five examples and shared controls | Codex | 100% | 100% |
| On-site guides, search, navigation and link checks | Codex and Terra | 100% | 100% |
| **Local website total** | | **2/2 · 100%** | **2/2 · 100%** |

The [site](wesbite/README.md) at `a055ecb` publishes 120 linked guides
from the checked-out repository. The six primary guides matched GitHub
at review. The overview adapts the README and illustrates an INVITE.
Search covers 422 page and section titles. Source files and third-party
references retain external links. Private caches, status ledgers and the
planning tree stay outside the website build.

- `docker build -f wesbite/Dockerfile --target static --output type=local,dest=.cache/ksip-website/dist .`
  exited 0 in Linux Docker. Astro checked 20 files with zero errors,
  warnings or hints and built 124 pages including the homepage, directory,
  license and notices. All 10 Node tests passed, including local page,
  fragment, search and GitHub Markdown link checks.
- The [browser commands](wesbite/README.md#browser-checks) exited 0 with
  the KSIP Playwright probe on isolated loopback. Chromium covered widths
  from 320 to 1440 CSS pixels, the five SDKs, keyboard selection, shared
  URLs, 22 homepage clipboard reads, a guide copy, mobile navigation,
  search, section jumps and table scrolling. No page or HTTP errors.
  An early run started before Astro was listening. A bounded readiness
  check fixed the race and the next two cold starts passed. The temporary
  preview container was removed.
- `docker compose -p ksip-website -f wesbite/compose.yaml up -d --no-build`
  exited 0 with the rebuilt dev image. Home, docs, policy, routing API
  and search returned HTTP 200. The integrated browser showed the homepage,
  examples and guides. After its resize operation stopped repainting,
  the Docker browser covered the remaining screen sizes and states.
- Terra checked local KSIP Docker resources during the scheduled pass.
  No safe removal candidates were found. Space recovered was 0 bytes.

Acceptance covers the local site. Physical devices, other browser engines
and a public host remain future checks. SIP acceptance gates are unchanged.

## 2026-12-27 · KSIP website

| Area | Owner | Source | Acceptance |
| --- | --- | ---: | ---: |
| Astro, shared branding, fonts and responsive page | Codex | 100% | 100% |
| Three.js flight, illustrated features and cursor | Codex | 100% | 100% |
| Five policy examples, controls and quick start | Terra and Codex | 100% | 100% |
| **Website total** | | **3/3 · 100%** | **3/3 · 100%** |

The [website](wesbite/README.md) at `85d79be` uses Astro 7.5.3, Three.js
0.188.0 and Node 24.23.0. The original brand images remain in `assets`.
The map and call routes are illustrations. Website acceptance covers the
local site only. SIP behavior, release gates and deployment are unchanged.

- `docker build -f wesbite/Dockerfile --target static --output type=local,dest=.cache/ksip-website/dist .`
  exited 0 in Linux Docker. Astro checked 12 files with zero errors,
  warnings or hints. The static build generated one page, the map and
  dependency notices. Node passed 5/5 checks covering PNG identity,
  internal links and controls, highlighted samples and generator commands,
  flight assets and fonts.
- `docker compose -p ksip-website -f wesbite/compose.yaml up --build -d`
  exited 0. The non-root dev server responded on 127.0.0.1:4321.
  The initial image prevented writes to Astro's cache. Installing the
  locked dependencies as the runtime user fixed that failure.
- The integrated browser showed no page overflow at 14 widths from 320 to
  1920 CSS pixels. Checked menu dismissal, keyboard tab selection, both
  directions of SDK selection, and all 15 copy actions across the five
  choices. A clipboard stand-in verified text and denied-write handling.
  Repeated the example checks on the exported site with `astro preview`.
  Verified pause, offscreen suspension, re-entry and WebGL loss and
  recovery. Simulated reduced motion and unavailable WebGL separately.

Physical devices and other browser engines remain unverified. Before a
public launch, check those targets and the chosen hosting origin. Refresh
the image tag, generator version and policy extracts with the next release.

## 2026-12-27 · Docker Hub release 0.1.0

| Area | Owner | Source | Acceptance |
| --- | --- | ---: | ---: |
| Public runtime and anonymous access | Codex | 100% | 100% |
| Docker and Compose guides | Codex | 100% | 100% |
| **Total** | | **2/2 · 100%** | **2/2 · 100%** |

Published [`rainxh11/ksip:0.1.0`](https://hub.docker.com/r/rainxh11/ksip)
from tracked source at `2852291e9386816f08451b6153d50df9cf312a8f`.
The immutable pull reference is
`rainxh11/ksip@sha256:8b9d28b61c2a6035f586e097d922012075e309fd3158d2c38500827585e538a5`.

- `docker build --platform linux/amd64 --target runtime --build-arg KSIP_FEATURES=browser-edge`
  used the locked Forge 0.2.2 release build. The runtime check
  `sh /check.sh browser-edge` passed in a read-only container running as
  UID and GID 10001. The SIPp lab passed 20/20 before publication.
- `docker push` and `docker pull` exited 0 for the versioned tag. Docker Hub
  reported public visibility. Anonymous registry requests verified the
  matching index digest, Linux/amd64 manifest and all three layer headers.
- The [quick start](README.md#run-ksip) started with and without mounted
  policy files. The Compose sample published UDP on 127.0.0.1:5060.
  An OPTIONS probe inside its network namespace received 200 OK.
  `docker compose build sipp` and `up --no-build --abort-on-container-exit --exit-code-from sipp`
  exited 0 with 20/20 checks on the published image.
- With the release selected, `lab/asterisk/run.sh` passed 7/7 checks per
  PBX and `run-group.sh` passed 4/4. Asterisk logged optional module and
  CSV recording errors. These checks cover signaling and media, excluding
  billing records. `lab/services/run.sh` passed 12/12 checks. All three
  scripts exited 0. A Linux Docker check resolved 285 links in nine guides.

Only Linux/amd64 was published. ARM64 and the separate DNS pinning
profile require their own builds and verification before distribution.

## 2026-12-27 · Built-in service examples

| Area | Owner | Source | Acceptance |
| --- | --- | ---: | ---: |
| Named SQL and REST lookups | Codex | 100% | 100% |
| Managed PostgreSQL, Redis, HTTP and WASI TCP | Codex | 100% | 100% |
| **Total** | | **2/2 · 100%** | **2/2 · 100%** |

These checks cover the [guide](documentations/built-in-services.md).
Linux Docker Forge 0.2.2 built temporary copies of the two Rust fixtures
with the Markdown helpers substituted. Both locked offline release builds
and both `wasm-tools validate` checks exited 0. The first validation command
had a trailing carriage return in the file path. The corrected rerun passed.

- `MSYS_NO_PATHCONV=1 sh lab/services/run.sh` with
  `KSIP_SERVICES_IMAGE=ksip:bench-access-native` passed 12 checks, exit 0,
  with the stock component and again with a Compose mount override for the
  example component. Git Bash path conversion had broken the initial run.
- `forge run --offline --locked -p ksip-runtime --bin external_conformance -- /tmp/probe.toml`
  using the managed lab profile passed twice, exit 0. The final run used
  the example request handler for 103 and 105 and checked a Redis hit,
  miss, rejected key and TCP echo in the fixture. It covered 24 numbered
  cases plus cancellation, saturation, recovery and revocation. These
  are Wasmtime checks against real services with synthetic SIP metadata.
- The Linux Docker link check passed 285 relative links across the README
  and six guides. The fixtures and runtime are unchanged. Other guest
  languages need their own managed bindings and conformance checks.

## 2026-12-27 · Managed browser edge and HOMER deployment

Codex integrated release `9d42575`. Each row covers one deployment check.
These scores describe the synthetic VPS run only.

| Area | Source | Acceptance |
| --- | ---: | ---: |
| Browser edge and Rust policy | 100% | 100% |
| HOMER 11 HTTPS UI and access control | 100% | 100% |
| Redacted KSIP HEPv3 capture and search | 100% | 100% |
| Total | 3/3 · 100% | 3/3 · 100% |

- Linux Docker build with `--build-arg KSIP_FEATURES=browser-edge` and private
  `Build.ps1` exited 0. Three guest tests passed. The deployed image and
  component digests matched the build.
- Coolify deployed HOMER 11.0.394 and KSIP independently. Initial offline
  HOMER startup failed before the DuckDB extensions were installed. The
  pinned image's `system --install-extensions` completed before isolated
  initialization. `check.sh` exited 0 with 24 healthy services, 4 completed
  jobs, 8 readiness endpoints, HTTPS UI and health checks, and 401 on
  anonymous search.
- `Verify.ps1` and `Browser.ps1` exited 0. Three registrations returned 200.
  All three SIP.js scenarios passed, including audio, mute, blind and
  attended transfer. The PBX reported zero active calls after teardown.
- Authenticated `/homer search --from 30m --limit 2000 --format json` for
  registration, call and default returned 126, 174 and 44 rows respectively.
  KSIP reported 344 attempted and 344 sent, with no send errors. Only KSIP
  exported to this store. Physical deletion after the configured seven days
  and sustained ingestion under load remain unverified on this VPS.

## 2026-12-27 · Native observation, public tooling and external services

Codex owns integration. Each mandatory HOMER matrix row, public guide set,
CLI distribution, full ASBC benchmark port and WASI milestone counts once. SIPp
capacity and profiling count as one item, and the ntex migration as one. The
percentages apply only to this work, rounded to one decimal. A source point
requires reviewed code and an acceptance point requires reproducible evidence
in the stated profile. Optional RTCP and direct HOMER OTLP are excluded.

| Area | Owner | Source | Acceptance |
| --- | --- | ---: | ---: |
| HEP-01–15, SIP-OBS-01–10 | Native and lab contributors | 25/25 · 100% | 25/25 · 100% |
| COR-01–11, SEC-01–07 | Integration | 18/18 · 100% | 18/18 · 100% |
| OBS-01–08 | Integration and load lab | 8/8 · 100% | 8/8 · 100% |
| Public guides and CLI | Documentation and release | 2/2 · 100% | 2/2 · 100% |
| Full ASBC benchmark port | Benchmarks | 1/1 · 100% | 1/1 · 100% |
| External services N0–N4, isolated deployment | WASI and integration | 5/5 · 100% | 5/5 · 100% |
| Capacity and profiling | Integration and profiling | 1/1 · 100% | 1/1 · 100% |
| WebSocket and HTTP migration | Transport, HTTP and integration | 1/1 · 100% | 1/1 · 100% |
| **Total** | | **61/61 · 100%** | **61/61 · 100%** |

### Evidence and limits

- Benchmark integration · [Paired integrated runs](benchmarks/asbc/access/directory/README.md#paired-runs-at-10-calls-per-second).
  `benchmarks/asbc/access/directory/run.ps1 -Integrated -TransactionsPerFlow 512`
  with `-Calls 100 -Rate 10` in reverse and default order exited 0,
  800/800 calls. At `-Calls 210 -Rate 30` the first attempt stopped
  when the C# listener failed to open. The harness now refreshes the
  short credential lease during startup. The startup cause is uncertain.
  Another C# attempt completed 73/210 with 137 failures. Both attempts
  exited nonzero. A fresh four-router run exited 0 with 840/840 calls.
  Setup p95 was 4 ms for Kamailio, 12 ms for Rust and Go, and 280 ms
  for C#. These short offers measure delivery and memory. Use the
  [70-second UDP results](benchmarks/asbc/capacity/README.md) for
  sustained rates on a different path. The Linux Docker link check
  passed 435 relative links in 42 guides.

- Benchmark integration · [Two tenants on one trunk](benchmarks/asbc/media/bridge/README.md#two-tenants-on-one-trunk).
  In Linux Docker, `benchmarks/asbc/media/bridge/run.ps1 -Integrated`
  exited 0 with 118 PASS lines across Kamailio and KSIP Rust, Go and C#.
  Each family kept a single access policy active through two concurrent
  registrations, identity denials, cancellation and late registration,
  a second wake and resume, operator and notifier checks, 30 inbound SIPp
  calls and an audio call from each tenant. A separate trunk router of
  the same family connected two Asterisk processes through RTPengine.
  All eight calls returned two distinct PCMU payloads and released the
  relay. The new path also runs under `compare.ps1 -Extended`. The last
  full extended run predates its addition. The final four-target
  `media/bridge/run.ps1 -RelayWebRTC` regression exited 0 with 94 PASS
  lines, 120 SIPp dialogs, four encrypted Chromium calls and confirmed
  relay release on each target. This completes the synthetic
  benchmark port. Desk phones, dispatcher changes and translated WebRTC
  still use separate fixtures. Production parity, real push delivery and
  shared usernames across tenants are unverified.

- Reference and access contributors · The five-second registration
  recheck exceeded the reference fixture's four-second deadline. A
  repeated 487 also interfered with the next call. The parking route
  now sets its own transaction timers, consumes the failure ACK and
  the probe waits up to eight seconds for resume. An early gateway
  assertion confused the SIP domain with the qualified recipient.
  It now checks both. Under `benchmarks/asbc/access`, `kamailio/run.ps1`
  passed 39 cases and `delivery/run.ps1` exited 0 for Kamailio and Rust.
  The SQLite journal verifies duplicate handling before acknowledging
  delivery. The 09:31 UTC Docker cleanup recovered 0 bytes.

- Native integration · [Via privacy](docs/adr/parked-via-privacy.md)
  now follows the parked transaction owner across WS replacement.
  Linux Docker Forge 0.2.2 `forge fmt --all -- --check`,
  `forge clippy --offline --locked --workspace --all-targets --all-features -- -D warnings`
  and `forge test --offline --locked --workspace --all-features`
  exited 0 with 984 passed and 21 ignored. The access `build.ps1 -OnlyHost`
  and `run.ps1 -FunctionalOnly` exited 0 for all three SDKs, 75 cases
  apiece including 13 live and late fork scenarios. The final
  `forge build --offline --locked -p ksip --features browser-edge,dns-pin --bin ksip`,
  telemetry check, transports, failure and effects probes and
  `lab/telemetry/correlate.sh` exited 0. All 53 checks passed, with
  44 frames in six HOMER searches, six Grafana series, a linked Tempo
  trace and a firing loss alert during successful CANCEL and ACK.

- Integration · [ntex listener migration](docs/adr/ntex-listeners.md).
  Replaced the per-connection thread and eventfd on native WS and WSS.
  The fixed-PBX bridge, operator API and metrics endpoint also use ntex.
  The 08:31 UTC local Docker inspection recovered 0 bytes. The first
  bridge build missed an import, and the first credential-buffer build
  needed an immutable slice for the HTTP codec. Both were fixed. Nine
  command tests passed. The first full test run then found an interrupted
  TLS handshake missing from the shutdown totals. Three focused server
  tests and an eight-connection regression passed after fixing cancellation.
  Linux Docker Forge 0.2.2 format check, offline locked workspace Clippy
  (all targets, all features, warnings denied) and workspace tests
  (all features) exited 0 with 983 passed, 21 ignored. The separate
  `forge test --offline --locked -p ksip-ws-edge -- --ignored` ran
  against `KSIP_ARTIFACTS=/workspace/artifacts` and passed all three,
  including a 22-second ringing hold and verified WS and WSS bridge
  traffic. The [browser lab](lab/browser/README.md) initially rejected
  its own fixed Vite origin. With the correct origin per test phase,
  `lab/browser/run.sh` exited 0 for nine Chromium cases with Asterisk,
  including forwarding, DND, mute, ordered answer, both transfers and
  denial. No production origin setting changed.

- Integration · The [listener comparison](benchmarks/asbc/access/README.md#listener-comparison)
  ran with two local release images. `access/listeners.ps1` ran once
  with the original 5 ms owner sleep, then in reverse order after
  switching to a timed event receive. Both exited 0 on all three SDKs.
  Two additional C# pairs exited 0. All 3,360 SIPp calls succeeded over
  16 individual trials. The final build used 12 threads at 32 flows
  versus 42, with higher PSS. HTTP query rates rose from about 49/s to
  194/s. C# call setup varied substantially. The 09:01 UTC scheduled
  cleanup reclaimed 0 bytes. After testing, integration released four
  temporary image tags, preserving the baseline and final images.

- Integration · The final access owner passed locked offline workspace
  format, strict Clippy and tests again (983 passed, 21 ignored).
  Three focused WS owner tests passed. The combined `browser-edge,dns-pin`
  build and `lab/telemetry/{check,transports,failure,effects}.py` plus
  `lab/telemetry/correlate.sh` exited 0 with 53 PASS markers on two runs,
  before and after replacing the owner sleep. Each run found 44 frames
  across six HOMER searches, samples in six Grafana series and a linked
  Tempo trace. The induced HEP loss alert fired. WS and WSS each emitted
  two SIP records with no keepalive records.

- Integration · `benchmarks/asbc/access/build.ps1 -OnlyHost`,
  `tenants/run.ps1` and `run.ps1 -FunctionalOnly` in the access directory
  passed for the final host and all three SDKs. Each passed 75 scenarios
  plus five tenant checks. The [matched sweep](benchmarks/asbc/access/README.md#kamailio-and-the-three-sdks-after-migration)
  ran with `-Calls 210 -Rates 30 -Trials 2 -TransactionsPerFlow 512`,
  exit 0. All 1,680 calls succeeded. Rust and Go used less peak PSS than
  Kamailio but had a higher p95. C# p95 ranged from 64 to 300 ms.
  The integrated two-tenant trial above followed this single-tenant run.
  The Linux Docker link check passed 423 relative links in 41 documents.
  The current tracked tree passed the private-name check.

- Integration · [Four-router comparison](benchmarks/asbc/README.md#run-the-comparison).
  Before the ntex migration, `benchmarks/asbc/compare.ps1 -RunId matchedprofiles1`
  and `-RunId jointprofiles2 -Extended` exited 0. The latter exercised
  all four targets through separate SIPp, authentication, dialog, desk,
  event, failover, offline delivery and encrypted media fixtures.
  The scenarios use separate services for some roles. They do not
  establish equivalence to one integrated production routing policy.

- Integration · [Registered access](benchmarks/asbc/access/README.md).
  Before the migration, the Docker host rebuild and three SDK functional
  runs passed. Each ran 23 access, 13 parking, 13 fork and 26 feature
  scenarios (75 cases and two summary markers). The reference passed
  36 cases. The [two-tenant probes](benchmarks/asbc/access/tenants/README.md)
  exited 0 on all four targets, with five checks each. The reference
  passed again with distinct synthetic passwords. An authenticated
  registration lookup now precedes check-sync. The test covers distinct
  usernames on one PBX. It does not establish shared-name isolation.

- Integration · [Browser to RTPengine](benchmarks/asbc/media/bridge/README.md#rtpengine-as-the-browser-endpoint).
  Linux Docker `access/build.ps1 -OnlyHost` and the four-target
  `media/bridge/run.ps1 -Translated` rerun passed with 104 markers.
  The additional `-RelayWebRTC` Rust call and four-target matrix
  passed with 24 and 94 markers respectively. Each target completed
  30 SIPp calls, then one Chromium call with the relay as its selected
  ICE peer. Both dialogs closed and all relay allocations were released.
  This path uses a fixed signaling fixture on the PBX side of access.
  Forge 0.2.2 formatting, locked offline all-feature workspace Clippy
  with all targets and warnings denied, and workspace tests exited 0
  with 975 passed and 20 ignored. Three focused WebRTC configuration
  tests and config Clippy also passed. The Linux Docker documentation
  check found 389 valid relative links across 36 files.

- Delivery contributor · [Offline event journal](benchmarks/asbc/access/delivery/README.md).
  `access/delivery/run.ps1 -Target` for each router exited 0.
  The Kamailio case covered a duplicate INVITE, replayed HTTP wake,
  authenticated reconnect and dialog teardown. Each KSIP SDK completed
  13 parking scenarios with a signed webhook and duplicate delivery.
  SQLite committed the records across connections in temporary storage.
  Host crash recovery and an actual phone receiving a push are untested.

- Integration · [Encrypted WS audio](benchmarks/asbc/media/bridge/README.md#chromium-media).
  In Linux Docker, `benchmarks/asbc/media/bridge/run.ps1 -WebRTC`
  exited 0 with 90 PASS markers, 120 SIPp calls and four Chromium
  calls. The `-Translated` matrix plus a fresh direct Rust run exited 0
  with 121 markers in all. Each translated call carried ICE, DTLS and
  66–68 media packets each way across disjoint internal networks.
  Chromium verified PCMU echo, mute and resume. BYE removed each relay.
  A host-only offer had stalled during DTLS. A local STUN responder now
  supplies the fixed mapping before the offer. This tests Asterisk as
  the encrypted endpoint and RTPengine on the plain leg. The isolated
  mapper does not model arbitrary NAT or public TURN.
  The 08:01 UTC scheduled cleanup retained all active and uncertain
  resources including stopped references. It reclaimed 0 bytes.

- Consultation affinity · Native and benchmark contributors. Linux
  Docker `benchmarks/asbc/dispatch/run.ps1 -Build` and the extended
  rerun without rebuilding both exited 0. The [final probe](benchmarks/asbc/dispatch/README.md)
  completed 33 dialogs across Rust, Go and C# plus 30 rejection and
  silent-drop checks. [Kamailio](benchmarks/asbc/dispatch-reference/README.md)
  completed seven dialogs and ten negative checks, exit 0. Duplicate
  final-response testing initially restored a closed dialog. The native
  owner now remembers the accepted tag through the transaction lifetime.
  All seven focused tests passed on rerun. Linux Docker Forge format,
  offline locked all-target all-feature Clippy with warnings denied and
  workspace tests passed (974 passed, 20 ignored, excluding the separate
  focused run). The combined browser-edge and dns-pin build, telemetry
  checker and live correlation runner exited 0 with 27 checks, 44 messages,
  six HOMER searches and samples from six Grafana series. The
  [decision](docs/adr/consultation-affinity.md) covers trusted UDP
  ingress and one configured domain. End-to-end attended transfer across
  tenants and changing cores remains outside this dispatcher test.

- Serial INVITE retry · Transaction, reference and integration contributors.
  [Test commands and eight scenarios](benchmarks/asbc/serial/README.md).
  Linux Docker `benchmarks/asbc/access/build.ps1 -OnlyHost` and
  `benchmarks/asbc/serial/run.ps1 -Targets` for each of Kamailio, Rust,
  Go and C# exited 0. All 32 cases passed. A received 408, 500 or 503
  started exactly one alternate branch. Duplicate and late failures
  received ACKs. A 403, 486, CANCEL or local timeout left the backup
  idle. Each KSIP run verified retransmission and the 32 s timeout.
  [The opt-in](docs/adr/serial-failure-retry.md) applies to a fixed pair.
  Selection across tenants, transfer affinity across changing core peers,
  browser media traversal and durable device delivery still need a
  combined comparison. The full ASBC row remains open.
  Linux Docker `forge fmt --all -- --check`, locked offline all-feature
  workspace Clippy with all targets and warnings denied, and
  `forge test --offline --locked --workspace --all-features` exited 0
  with 967 passed and 20 ignored. The browser-edge and dns-pin build,
  telemetry checker and live correlation runner passed again (27 checks,
  44 messages, six HOMER searches and six Grafana series). The link check
  passed 379 relative links in 34 documents. Scheduled local cleanup
  reclaimed 0 bytes and left uncertain resources intact.

- Registration commands · Integration and benchmark contributors. The
  [opt-in operator event](docs/adr/ws-feature-events.md#local-check-sync-command)
  accepts one fixed action for one tenant and SIP user on localhost.
  [Kamailio](benchmarks/asbc/access/kamailio/README.md#synthetic-management-command)
  pins the registration while relaying the internally generated NOTIFY.
  In Linux Docker `benchmarks/asbc/access/build.ps1 -OnlyHost` and the
  three SDK runs of `access/run.ps1 -FunctionalOnly -Target` exited 0.
  The reference used `access/kamailio/run.ps1` (36 tests, exit 0).
  Each KSIP target passed 76 checks including 25 subscription scenarios.
  The Rust `subscriptions.py --timers` run passed 27 scenarios.
  The offline locked Forge workspace with all features passed 963 tests
  with 20 ignored, formatting and all-target Clippy with warnings denied.
  `access/directory/run.ps1 -Combined -Calls 200 -Rate 20 -TransactionsPerFlow 512 -RunId operator1`
  exited 0 with 800/800 calls and 2,400 correlated requests following
  credential recovery and command delivery. The timed portion overlapped
  other functional checks. HTTP 200 means queued. No hardware, durable
  delivery, arbitrary command or multi-device selection claim is made.
  `media/bridge/run.ps1 -Targets kamailio,rust,go,csharp` initially failed
  twice at the gateway (second attempt SIP 500). A repeat passed without a
  routing change. After adding relay and dialplan readiness checks the
  four-target run exited 0 with 70 checks, 120 inbound calls, four linked
  audio echoes and all relay sessions released. Three further fresh
  Kamailio runs passed 48 checks, 90 inbound calls and three linked calls
  with teardown. The 500 cause is unproven.
  The locked offline Forge build with `browser-edge,dns-pin`,
  `lab/telemetry/check.py` and `lab/telemetry/correlate.sh` exited 0.
  The 27 passing checks included six HOMER searches matching 44 frames,
  Tempo correlation, six Grafana time series and a forced HEP loss alert.
  The documentation check passed 368 relative links across 32 files.

- Desk signaling · [KSIP](benchmarks/asbc/desk/README.md) and
  [Kamailio](benchmarks/asbc/desk-reference/README.md). The Linux Docker
  runtime build with `KSIP_FEATURES=browser-edge` passed. The three
  `benchmarks/asbc/desk/run.ps1 -Target` runs (Rust, Go, C#) exited 0
  with 40 checks each. Dialog and presence notifications followed the
  authenticated UDP source through refresh, initial provider failover and
  revocation. A socket bound to the advertised Contact received none.
  The first reference test after an early NOTIFY and 503 reproduced an
  unintended retry (exit 1). The corrected `desk-reference/run.ps1` exited
  0 with 94 checks across three modes. KSIP replaced the branch after
  16 s of silence within the original 32 s deadline. A provisional response
  suppressed the silence retry. The reference uses a 3 s timer.
  Offline locked Forge workspace tests with all features passed 959 with
  20 ignored. Formatting and Clippy with warnings denied passed. C# package
  vulnerability feeds were unavailable. Port translation used loopback
  sockets and synthetic peers. Physical phones remain untested.

- Access comparison · [Via and Contact privacy](benchmarks/asbc/access/kamailio/README.md#opt-in-via-and-contact-privacy).
  The initial reference leaked the PBX Contact (focused test exit 1).
  The corrected fixture masks the initial request and response Contacts,
  validates the single-hop headers before publishing a dialog, and passed
  33/33 cases with `access/kamailio/run.ps1`. In Linux Docker the
  `media/bridge/run.ps1 -Targets kamailio,rust,go,csharp` rerun passed
  66 checks, including four RTP echoes and teardown. With the additional
  SIPp answer assertion, `access/directory/run.ps1 -Combined -Calls 200
  -Rate 20 -TransactionsPerFlow 512 -RunId aliasedContacts` exited 0 with
  800/800 calls. The directory probe checks both legs on outbound calls,
  and the inbound workload checks 800 WS INVITE and 800 UDP reply Contacts.
  This does not prove NAT traversal or hide every SIP header. Docker link
  validation passed 364 links in 32 documents. The 07:01 UTC cleanup
  reclaimed 0 bytes.

- Native access and integration · [WS notifier failover](docs/adr/ws-feature-events.md#initial-subscription-failover).
  A new subscription may switch once to a configured backup on silence,
  408, 500 or 503. Existing dialogs stay bound. Linux Docker Forge 0.2.2
  `fmt --all -- --check`, `clippy --offline --locked --workspace --all-targets
  --all-features -- -D warnings` and `test --offline --locked --workspace
  --all-features` passed (958 passed, 20 ignored). The host rebuild,
  single-provider Rust timer test (23 cases), Kamailio suite (32 cases)
  and `access/directory/run.ps1 -Combined -TransactionsPerFlow 512 -Calls 200
  -Rate 20 -RunId failover1` exited 0. All four targets handled 403, 408,
  500 twice, 503 and silence, then completed 800/800 calls. With added
  KSIP early NOTIFY and refresh checks, `media/bridge/run.ps1 -Targets
  rust,kamailio,csharp,go` passed 66 checks including 120 inbound calls
  and four linked audio calls. The locked offline browser-edge and dns-pin
  Forge build, telemetry check and correlation lab passed with 27 markers
  including 44 captured messages and six successful searches. The link
  check passed 362 links in 32 documents. The comparison uses synthetic
  providers with a shared trust domain. Provider-side deduplication after
  a lost final response is unverified.

- Benchmark integration · [Linked WS and trunk audio](benchmarks/asbc/media/bridge/README.md).
  Linux Docker `./benchmarks/asbc/media/bridge/run.ps1 -Targets go,csharp,kamailio,rust`
  exited 0 with 40 checks. Each target confirmed registration from a
  PostgreSQL-backed Digest challenge, recovered a lost SUBSCRIBE, blocked
  two destinations and completed 30 SIPp calls. Each reused the same WS
  flow for a PCMU call through an Asterisk gateway, a separate trunk proxy,
  RTPengine and a second Asterisk process. Two random payloads returned,
  the relay saw traffic and its session disappeared after BYE on all four.
  The first gateway returned 503 until the trunk gained a Docker DNS alias.
  The fixed media profile rejected telephone-event, so the gateway offers
  PCMU alone. `access/kamailio/run.ps1` passed 29 tests with networking
  disabled. The Docker link check passed 359 links in 32 documents.
  This checks a single tenant with synthetic registration and plain RTP.
  At this point the suite still lacked a combined tenant, wake, notifier
  and trunk scenario. See the later two-tenant trial above.

- Feature events · An unanswered renewal kept retransmitting after watch
  expiry. The Rust wire regression failed before the change (exit 1).
  Native retries and timeout cleanup now require the owning transaction
  ID. Linux Docker `access/build.ps1 -OnlyHost`, each SDK's `access/run.ps1
  -FunctionalOnly` (70 cases each) and the Rust `subscriptions.py --timers`
  run (23 cases including Call-ID reuse after expiry) exited 0. All four
  routers retried an identical authenticated SUBSCRIBE after a lost packet,
  then passed 800/800 calls with `directory/run.ps1 -Combined -Calls 200
  -Rate 20 -TransactionsPerFlow 512 -RunId eventRetry`. This covers one
  notifier, without alternate destinations. Forge 0.2.2 format and Clippy
  passed. The initial workspace test exited 101 on a locked CDR ledger.
  The isolated CDR case and unchanged `forge test --offline --locked
  --workspace --all-features` rerun exited 0 (958 passed, 20 ignored).
  The cause of the transient ledger failure remains undetermined.

- Integration · [Mobile header migration](docs/adr/push-header-namespace.md).
  The public default is now `X-Ksip-`. Existing deployments must set the
  namespace before upgrading. The current tracked tree passed the private
  identifier check. Linux Docker Forge 0.2.2 `fmt --all -- --check`,
  `clippy --offline --locked --workspace --all-targets --all-features -- -D warnings`
  and `test --offline --locked --workspace --all-features` exited 0 with
  958 passed and 20 ignored. Browser `tsc --noEmit` and the relative link
  check (351 links, 31 documents) passed. After `access/build.ps1 -OnlyHost`,
  the custom namespace passed 13 parking cases. At defaults, `access/run.ps1
  -Target <sdk> -FunctionalOnly` passed 69 cases per SDK. The four-router
  `directory/run.ps1 -Combined -TransactionsPerFlow 512 -Calls 200 -Rate 20
  -RunId publicHeaders` exited 0 with 800 calls and 2,400 requests. The
  browser-edge and dns-pin Forge build, telemetry check and correlation
  runner exited 0 with 27 PASS lines including 44 messages, six HOMER
  searches and six Grafana series. The 06:31 UTC cleanup reclaimed 0 bytes.

- Media integration · [Four-target PCMU run](benchmarks/asbc/media/README.md).
  In Linux Docker, `media/run.ps1 -Targets kamailio,csharp,rust,go` exited
  0 with 28 checks. The four SIPp answer runs, four PCMU echo dialogs,
  four busy and four cancelled calls all passed. All eight failed-call
  relay sessions disappeared 32.2 seconds after the respective SIPp run.
  The initial Kamailio attempt needed a writable runtime directory. The
  first busy probe observed an extra Call-ID until the local negative ACK
  was passed to TM. The isolated reference smoke also passed four checks.
  Relative link validation passed 349 links in 30 documents. This covers
  fixed UDP routes, separate from WS registration, NAT and multi-PBX tests.

- Native configuration · The original C# UDP proxy profile rejected the
  media fixture. The separate [fixed media profile](docs/adr/csharp.md#fixed-udp-media-policy)
  passed three focused C# configuration tests. Linux Docker Forge 0.2.2
  `fmt --all -- --check`, `clippy --offline --locked --workspace --all-targets
  --all-features -- -D warnings` and `test --offline --locked --workspace
  --all-features` exited 0 with 957 passed and 20 ignored. The profile
  keeps the existing UDP runtime limits and excludes delayed offer, WebRTC,
  grouped routing, reload, recovery and guest media control.

- Access host and integration · [Teardown pressure](benchmarks/asbc/access/directory/README.md#pressure-and-teardown).
  The 200-call run at 20/s originally finished 125 C# and 126 Rust and Go
  calls with 256 slots. Four to six answered calls lacked BYE. At 512,
  C# stopped at 170 because completed dialogs retained both aliases. The
  revised owner keeps room for teardown at INVITE admission and retires both
  aliases after native BYE success. The default remains 64. In Linux Docker,
  `access/build.ps1 -OnlyHost` and `directory/run.ps1 -Combined -Calls 200
  -Rate 20 -TransactionsPerFlow 512 -RunId teardown512` exited 0. All four
  targets completed 800/800 calls and 2,400 requests in total. Repeating
  with `-TransactionsPerFlow 256 -Targets csharp,go,rust -CheckTeardownLimit
  -RunId teardown256` exited 0 for the negative test. SIPp exited 1 per
  target with 128 completed, 72 failed and exactly 128 of each WS request.
  These short runs overlapped other validation. The two focused native
  tests and the Linux Docker Forge workspace format check, all-target
  all-feature Clippy with warnings denied and all-feature tests exited 0
  (956 passed, 20 ignored). This does not guarantee capacity for crossed
  BYEs or arbitrary in-dialog work at the limit.
- Access regression · `access/run.ps1 -Target <sdk> -FunctionalOnly` passed
  69 scenarios per release component (23 access, 13 parking, 13 forks, 20
  subscriptions). `asbc/run.ps1 -CheckHealth -CheckOptions -Calls 30 -Rate 5
  -Image ksip:bench-access-native` on each target yielded 120 INVITEs, ACKs
  and BYEs each at Asterisk. The locked offline Forge build with
  `browser-edge,dns-pin`, `lab/telemetry/check.py` and
  `lab/telemetry/correlate.sh` reported 27 PASS lines including 44 HEP
  messages, six HOMER searches, Tempo and six Grafana series. All exited 0.

- Benchmark integration · [Combined signaling](benchmarks/asbc/access/directory/README.md#combined-signaling-trial)
  passed in Linux Docker with `directory/run.ps1 -Combined -RunId combinedAccess`
  (exit 0). Four live routers each rotated and suspended credentials, exchanged
  SUBSCRIBE/NOTIFY, rejected a mismatched event and kept two forbidden targets
  off the PBX. Four outbound SDP dialogs completed and all 400 inbound calls
  passed with 1,200 Via/branch checks. The Kamailio worker passed 29/29 tests.
  Single-hop inbound Via privacy does not establish full topology hiding or
  RTP handling. The 06:01 UTC scheduled cleanup recovered 0 bytes.

- Benchmark integration · The [directory trial](benchmarks/asbc/access/directory/README.md)
  used PostgreSQL and a synthetic challenging registrar. The first 100-call
  run crossed the six-second lease and failed. With two-second renewal,
  `directory/run.ps1 -RunId renewed -Targets rust,go,csharp,kamailio`
  passed 400/400 calls, 1,200 WS requests and four 200/200/403/200 sequences.
  `access/sweep.ps1 -RunId afterDirectory -Trials 1 -Rates 20 -Calls 100`
  passed 400/400 without the directory. Both exited 0 in Linux Docker.
  The reference worker also passed 27 wire cases including five Digest tests.
  Revocation waits for expiry on KSIP and each registration uses a new Call-ID.

- Integration · After the desk, dispatcher and health profile changes, the Linux
  Docker Forge 0.2.2 commands `forge fmt --all -- --check`,
  `forge clippy --offline --locked --workspace --all-targets --all-features -- -D warnings`
  and `forge test --offline --locked --workspace --all-features` exited 0.
  954 passed and 20 were ignored. The dispatcher and trusted health tests
  also passed separately. The public link check passed 321 links in 26 documents.
- [Trusted OPTIONS](docs/adr/trusted-health-options.md) · The original
  application-domain probe timed out. The opt-in replacement passed
  `run.ps1 -CheckHealth -CheckOptions -Rate 5 -Calls 30` on all four
  targets, exit 0. The observer counted 120 INVITEs, 120 ACKs, 120 BYEs
  and no forwarded probes. The four one-call repeats with an additional
  untrusted OPTIONS sender also exited 0 with no response to that sender.
- [Desk phones](benchmarks/asbc/desk/README.md) · `desk/run.ps1 -Target <sdk>`
  exited 0 with 19 UDP wire checks for each of Rust, Go and C#. The C#
  offline restore could not reach its vulnerability feed. The independent
  `desk-reference/run.ps1` passed Digest, presence, dialog, timeout and
  stale revision checks in Docker. Its single-account, 64-admission fixture
  cannot establish concurrency or general registrar parity.
- [Two upstreams](benchmarks/asbc/dispatch/README.md) · `dispatch/run.ps1 -Build`
  exited 0 with 21 confirmed dialogs, expected SDP address and BYE 200.
  `dispatch-reference/run.ps1` passed five calls with inactive-member
  selection and recovery. The probes do not check media or delivery of
  every ACK. Only new calls move to a healthy peer.
- Integration · After WebSocket scheduling, subscriptions and guest lifetime
  instrumentation, the Linux Docker Forge workspace format check, all-feature
  Clippy with warnings denied and all-feature tests exited 0. The test run
  passed 952 with 20 ignored. The opt-in feature policy test passed separately
  with a real Rust component. The later capacity boundary test passed 1/1.
  The scheduled Docker checks at 05:01 and 05:31 UTC reclaimed 0 bytes.
- [Registered access](benchmarks/asbc/access/README.md) · Linux Docker
  `access/build.ps1 -OnlyHost`, the three SDK builds and reference build
  exited 0. `access/run.ps1 -Target <target> -FunctionalOnly` passed
  69 checks per KSIP release component, including 13 fork cases per SDK.
  The expanded Kamailio runner passed 16/16. The Rust feature timer run
  passed 21 checks including a 32-second timeout. The initial 100-call
  trial at 20/s filled 64 transaction slots. `access/sweep.ps1 -RunId matched1
  -Rates 20 -Trials 1` exited 0 with 400/400 calls and 1,200 WS requests
  using 256 slots per KSIP flow. Registration setup, notification traffic
  and media are outside this measurement. The extended reference passed
  18 checks with opt-in offline parking. The subsequent `wsfinal` and
  `wsisolated` sweeps at 20/s, 100 calls and two trials exited 0,
  each with 800/800 calls and 2,400 WS requests. Only the second ran
  entirely outside the dispatcher checks. Broader routing parity remains open.
- Benchmark integration · `access/kamailio/run.ps1` passed 22 tests
  after adding replacement registration and per-call wake correlation.
  A controlled CANCEL between peer selection and resume initially lacked
  INVITE 487. The corrected run saw CANCEL 200, INVITE 487 and no revived
  branch. It covers that ordering and a synthetic single-device webhook.
  The final registered-path control (`access/run.ps1 -Target kamailio
  -LoadOnly -Rate 20 -Calls 100`) exited 0 with 100/100 successful calls.
- Linux Docker, Forge 0.2.2. Baseline `forge test --offline --locked -p ksip-sip -p ksip-transport -p ksip-transaction`
  exited 101 on a networkless container (two dispatcher cases). The Docker
  bridge repeat exited 0 with 372 passes. After native integration, before
  the external-services changes, `forge fmt --all -- --check`,
  `forge clippy --offline --locked --workspace --all-targets --all-features -- -D warnings`
  and `forge test --offline --locked --workspace --all-features` exited 0,
  930 passed and 18 ignored. The same three gates after external I/O
  and the final transaction changes exited 0 with 943 passed and 19
  ignored. Five selected isolated race tests passed
  separately, including registration admission and deferred-owner churn.
- [HEP and access](docs/observation.md) · `python3 lab/telemetry/check.py`
  exited 0. Independent decode, invalid trust, quotas, reload and stalled
  shutdown settled 226 attempts with zero retained bytes. The ten-minute
  `lab/telemetry/soak.py` run exited 0 with 180 reloads, 3,000 successful
  OPTIONS, 3,000 decoded and 3,000 unavailable observations. Each of 60
  cycles returned to two threads and five file descriptors.
- [HOMER](lab/homer/README.md) · `run.sh` and `storage.sh` exited 0. The
  authenticated upstream UI opened a real 18-message ladder with three hosts
  via a temporary loopback port. The storage run passed 14 search assertions
  and four unauthorized checks across pressure, aging, upgrade and rollback.
  This is a single operator trust domain with separate deployments for
  isolation. Asterisk raw capture is restricted to synthetic tests.
- [Telemetry](lab/telemetry) · `run.ps1` and `correlate.sh` exited 0.
  Twelve fragmented transport observations, eight outage cases, six signed
  reload scenarios, 44 decoded frames matched in HOMER, six Grafana series,
  a live alert, and a Tempo trace linking a generation-1 resume to a distinct
  REGISTER. `effects.py --churn` passed 12 traces and `forks.py` six cases.
  The cluster, failover and media checks exited 0 with 31, 14 and 11 records
  respectively. RTPengine rewrites were verified on both SDP directions.
- [Load](lab/observe-load/REPORT.md) · 10/10 warmed trials passed, 6,500
  calls, including refused and stalled receivers. The first sequential
  comparison missed the latency threshold. Synchronized control, off
  and capture runs at 10 calls/s passed 12/12 trials, 8,400 calls,
  pooled p95 of 56 ms in each group and 30,800 independently decoded
  frames. All three settings overloaded at 50/s on the earlier build.
  After the health path changes, `forge build --locked --offline -p ksip
  --features browser-edge,dns-pin --bin ksip`, `lab/telemetry/check.py` and
  `lab/telemetry/correlate.sh` exited 0. The 27 PASS lines included 44
  matched frames across six searchable groups, six Grafana series, Tempo
  correlation and a triggered loss alert with working CANCEL and ACK.
- [Public guides](documentations/kamailio-comparison.md) · 239 links,
  10 Kamailio syntax checks, six cases per primary SDK and 24 mocked HTTP
  checks passed. Native adapter snippets are illustrative. Four CLI tests
  passed. Clean Node 22.14.0 Docker downloaded `ksip-routing@0.1.0`,
  matched the reviewed tarball byte for byte and generated all five starters
  with `npx` (exit 0).
- [ASBC](benchmarks/asbc) · 24/24 restricted-policy trials, 720 calls at
  5/10/20 calls per second, exit 0. This covers a common routing subset.
  Production authentication, media, registration and distributed state are
  outside these measurements. The Asterisk busy and retransmission
  suite passed 8/8 scenarios with correlated upstream branch checks.
  Full parity requires further guest capabilities and lifecycle fixtures
  listed in the [comparison](benchmarks/asbc/README.md).
- External services · N0 runtime tests with `--include-ignored` passed 25
  cases, component validation exited 0. [Fixture checks](lab/external-services/infra)
  via Compose `test-runner` and `postgres-check` exited 0, including TLS,
  role and key restrictions and a lost response after commit.
- [External services](lab/external-services/ACCEPTANCE.md) · N1–N3 direct
  networking, managed HTTPS, PostgreSQL, Redis and deferred work passed
  within the standalone deployment scope. The continuation run had 45
  dialogs, 552 HEP records and 604 spans. The combined HOMER and Grafana
  test (`correlate.sh --continuation`) exited 0 with 48 searchable frames
  and 62 spans. Signed reload (`reload.ps1`) covered 14 direct and 14
  deferred calls and exactly one insert after duplication and a trap.
  The `run.ps1 -Soak` run exited 0 after 5,400 expected decisions in
  615.955 s, with no denied-target requests and a 75 ms shutdown.
- [N4 process isolation and replacement](lab/external-services/sip/rotation/README.md)
  · `rotation/run.ps1` exited 0 with six checks covering hostile workloads,
  saturation, credential and trust root rejection, canary and promotion.
  [Linked registration](lab/external-services/sip/registration/README.md)
  via `registration/run.ps1` exited 0 in three SIPIO-11/12 cases. Each call
  had one HTTPS request despite retransmission and released both guest
  resource tables during parking. A synthetic PBX connects two processes.
  N4 credit covers measured scale, fault and rotation behavior with one
  tenant per process. Optional cluster continuity, UDP guest sockets,
  WASI 0.3 and unqualified adapters stay disabled. No same-process
  combination of external jobs and the registration owner is claimed.
- [Profiling](benchmarks/asbc/profiling/README.md) · five Linux Callgrind
  runs via `profiling/run.ps1` exited 0, 700 completed calls in all.
  The paired Rust profiles dropped from 587,554,115 to 361,853,738
  instructions. The C# memory conservation experiment left the hot
  memory fill unchanged and was discarded. The intervening Docker
  outage interrupted a Go trial and workspace tests. Docker Desktop and
  WSL were restarted and both interrupted checks passed on repeat.
- [Capacity](benchmarks/asbc/capacity/README.md) · `capacity/run.ps1`
  and the Linux Docker `summary.py` cross-check recorded 68 trials,
  33 clean and 35 failed offers. Completed sweeps returned 0 including
  deliberate overload. The caller exited 1 for losses or 255 on timeout.
  Two exploratory searches stopped between trials. The highest clean
  70-second offers in that series were 400/s for Kamailio, 250/s for KSIP Rust and Go
  and 30/s for C#. C# lost calls on one repeat at 30/s. Every 10,000/s
  burst failed. KSIP used increased transaction and peer limits on the
  final sweep. At a matched 200/s the reference still used less CPU
  and memory. No production capacity or end-to-end parity claim.
- Integration · The next 12 trials used `-Seconds 70` and
  `-KamailioSharedMiB 256` or `-MaxTransactions 32768 -PeerRequestRate 1000`.
  The Docker summary exited 0. Nine passed and three lost calls. The
  reference passed 61,250/61,250 at 875/s and the receiver failed 15
  at 1,000/s. Both Rust and Go passed 35,000/35,000 at 500/s and lost
  calls at 550/s. At 500/s the reference sampled 83.28 MiB peak and
  25.87% mean CPU against 161.3 MiB and 59.7% for Rust, 160.9 MiB and
  59.41% for Go. See the [trial rows](benchmarks/asbc/capacity/trials.txt).
- Capacity follow-up · The same KSIP build with C# and the larger limits
  passed at 25, 30, 35, 45 and 50/s. At 50/s both endpoints completed
  3,500 calls, p95 was 40 ms and peak memory was 99.47 MiB. It lost
  calls at 55/s and 62/s. Both `capacity/run.ps1` and `bracket.ps1`
  exited 0. Live and offline qualification now share the 95% steady
  rate gate. Linux Docker `test_qualification.py` passed 4/4 and
  `summary.py` reproduced 87 rows from raw counters, 47 clean and
  40 failed. Recomputing earlier central rates changed no verdicts.
- Final release regression · `extended.ps1` and `run.ps1` with the
  optimized image returned 0 across Rust, Go and C#. All six busy and
  cancellation scenarios passed. Asterisk observed 90 INVITEs, 90 ACKs
  and 90 BYEs for 90 answered calls. The six trusted denials and three
  untrusted drops produced no upstream branch.

## 2026-12-27 · SIP.js access interoperability

Owner: Codex integration with Rust guest, browser, tenant and console workers.
The following percentages count only the three listed browser scenarios.
Each has a reviewed implementation and a passing real browser run.

| Scenario | Source | Acceptance |
|---|---:|---:|
| WSS registration, call, two-way audio, mute and teardown | 100% | 100% |
| Blind REFER, completion and transferred audio | 100% | 100% |
| Hold, consultation, attended REFER with Replaces and transferred audio | 100% | 100% |
| Total (3 scenarios) | 100% | 100% |

Linux Docker with Forge 0.2.2, both commands exited 0, 382 passed and 9 ignored.

- `forge test --offline --locked -p ksip-config -p ksip-ws-edge -p ksip --features browser-edge --lib --bins`
- `forge test --offline --locked -p ksip --features browser-edge --test ws_upstream --test console`

The private Build.ps1 compiled the Rust SDK guest for loopback and deployment
with 3 policy tests per build and component validation (exit 0). The release
binary passed 23 access_server_wire.py scenarios and 6 live/late fork
scenarios with the loopback guest. On the managed VPS, Verify.ps1 received
three REGISTER 200 responses. Browser.ps1 ran the Linux Docker access phase
from lab/browser/app/ACCESS.md using SIP.js 0.21.2, with 3/3 passing (exit 0).
Readiness passed for 23 services, 4 jobs and 8 HTTP endpoints. Local cleanup
inspection recovered 0 bytes.

The browser suite used synthetic users from one tenant. Separate gates remain
for the second tenant, physical phones and push delivery, presence and feature
events, dispatcher failover, DMQ and full migration. The independent browser
lab does not exercise the private web application.

## Production migration

**Production cutover is open.** The earlier 100% was the score for 32
selected groups of laboratory checks across multiple releases. It did
not measure the complete module catalog, every private route or a single
deployable release. There is no defensible whole-project percentage yet.

### Routing SDK starters and local npm package, 2026-12-27

Terra implemented the language SDKs and templates. The KSIP orchestrator
integrated the component adapter, reviewed the generator and ran the
[Docker checks](docs/routing-starters.md). Percentages cover only the
synchronous starter tasks and their named local checks. Each row has equal
weight. Production migration and full SDK feature parity are separate.

| Area | Reviewed source | Local acceptance |
|---|---:|---:|
| TypeScript SDK and strict guest | 100% | 100% |
| Dart SDK and strict guest | 100% | 100% |
| Rust CLI, WASI launcher and npm package | 100% | 100% |
| Standalone C#, Rust, Go, TypeScript and Dart starters | 100% | 100% |
| **Total for these four tasks** | **100%** | **100%** |

- Docker package build exited 0. Forge v0.2.2 formatting, four CLI unit
  tests, Clippy with warnings denied and the locked WASI release build
  passed. Offline npm checks covered the tarball, installed command, SDK
  aliases, duplicate options, invalid SDKs, traversal, symlinks and overwrite
  refusal. Use `npx --package=./path/to/package.tgz ksip-routing` with SDK
  arguments. Passing the raw tarball as an executable failed.
- Five generated Docker builds exited 0. C# passed 11 cases after a
  transient NuGet download retry. Rust passed its policy test and Go passed
  `go test ./policy`. TypeScript passed six Node tests. Dart analysis, policy
  tests and the isolated JS bridge check passed. The final Go and C# builds
  reused previously successful Docker layers.
- In Linux Docker, `forge fmt --all -- --check`,
  `forge clippy --locked -p ksip-runtime --bin starter_conformance -- -D warnings`
  and `forge test --locked -p ksip-runtime` exited 0 with 24 runtime tests
  passed. The locked checker build and all five generated Wasmtime checks
  exited 0. C# uses the C# proxy profile. The other four use strict linking.
  Dart originally exhausted fuel during initialization. The offline build
  now snapshots guest startup, preserving the existing host limits.
- No registry publication, SIP traffic, production changes or deployment
  acceptance in this task. The package uses Node's experimental WASI API.
  The TypeScript and Dart SDKs support request metadata and synchronous
  decisions. Next gates for broader use include real network scenarios,
  deferred operations and sustained latency and memory measurements.

### C# browser access profile, 2026-12-26

The KSIP orchestrator reviewed the configuration and runtime changes and
integrated the separate C# access guest. The opt-in `csharp-access` profile
uses the existing read-only clock linker with bounded WebSocket access and
mandatory deferred, late and live fork interfaces. The strict linker still
rejects the C# guest. This is a scoped lab result.

| Area | Reviewed source | Local acceptance |
|---|---:|---:|
| Config, runtime and browser edge | 100% | 100% of 433 enabled tests |
| External C# policy | 100% | 74/74 assertions |
| SIP wire and Compose fixtures | 100% | 68/68 checks |
| **Local scope total** | **100%** | **575/575 enabled checks** |

Linux Docker with 0xtlt Forge v0.2.2 ran `forge fmt --all -- --check`,
`forge test --locked -p ksip-config -p ksip-runtime -p ksip --features browser-edge`
and the same package selection with `forge clippy --locked` and
`--all-targets -- -D warnings`. All exited 0. Eleven fixture-dependent
tests were ignored by the Rust suite and are excluded from the totals.
An intermediate network-disabled run failed the media crash test's
private-interface lookup. The complete rerun passed on a Docker bridge.
The SIP wire tests ran with networking disabled.

`docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:private-deployment-csharp .`
and `forge run --locked -p ksip-runtime --bin failure_conformance -- --csharp-access-deferred /out/wire.wasm`
exited 0. The external guest tests covered 23 access checks, 18 dialog and
cleanup checks, 10 device scenarios, seven live and six late fork scenarios,
and four checks against synthetic identity and PBX peers with real MariaDB.
The external C# project holds the deployment, test selection and local logs.
The next gate is interoperability with the actual private services and devices.
No production cutover, media or carrier acceptance is implied.

### Desk phones deferred until production server access

At the operator's request, resume private `kamailio-events` integration and
physical phone testing when the operator provides the production server.
These checks remain in the [first-cutover scope](docs/adr/desk-phone-subscriptions.md).
The deferral leaves the four route families below unaccepted.
Source credit means the narrow direction and package are implemented
in KSIP. Acceptance here requires the actual private path on a physical
phone. The [synthetic gate](lab/desk-phones/README.md) is separate.

| Desk phone route | Reviewed source | Physical acceptance |
|---|---:|---:|
| BLF via dialog subscriptions | 1/1 (100%) | 0/1 (0%) |
| Presence subscription relay | 1/1 (100%) | 0/1 (0%) |
| DND and forwarding feature synchronization | 0/1 (0%) | 0/1 (0%) |
| Mailbox notification delivery | 0/1 (0%) | 0/1 (0%) |
| **Total for these phone routes** | **2/4 (50%)** | **0/4 (0%)** |

The new image from `98ad2c1` passed 19/19 synthetic UDP phone checks
and 45/45 access regressions. All 927 Rust tests passed in Docker,
including 12 isolated host tests and six live RTPengine tests. Both
Rust SDK policy configurations passed five tests each.
Deployment validation still covers the event provider, phone models
and tenant-specific upstream REGISTER path.
See the [run record](docs/replacement-progress.md#desk-phone-subscription-relay).
No real user's phone or feature settings were changed.

### Earlier candidate from 8cbb8dd

| Candidate lab scope | Reviewed source | Acceptance |
|---|---:|---:|
| Five planned runner profiles | 5/5 (100%) | 5/5 (100%) |
| Fault, services and low-rate traffic profiles | 3/3 (100%) | 3/3 (100%) |
| Private Android scenarios | 6/6 (100%) | 6/6 (100%) |
| Private browser scenarios | 10/10 (100%) | 10/10 (100%) |
| **Total for these profiles and scenarios** | **24/24 (100%)** | **24/24 (100%)** |
| **Total production migration** | **Unmeasured** | **Open** |

Each row counts its named test profiles or client scenarios once. The
[full evidence](docs/replacement-progress.md#one-candidate-across-the-public-and-private-labs)
records the candidate from `8cbb8dd`, commands, owners and failures.
The [runner](deploy/lab/README.md) passed all six serial gates plus
the two opt-in suites. Strict comparison remains **3/4, exit 1**.
Migration acceptance is **4/4, exit 0** with only the approved 180.
The two load runs completed 360 calls at one call per second.

Both private suites passed on the candidate with the original access
policy and real push gateway. The first Android run lost connectivity to
its test controller. A loopback retry passed. The phone returned 403 to
an early UPDATE in both runs and a crossed BYE in the first. The
[wire regressions](docs/replacement-progress.md#additional-candidate-checks)
verified the proxy preserved both responses. The previous VPS edge was
restored and verified idle.

Open work includes handset compatibility, private reference comparisons,
desk-phone deployment checks, sustained capacity, a long soak,
deployment [security review](docs/security-boundaries.md), trusted
release provenance and production recovery procedures. Review shadow
decisions and obtain operational approval before a canary. The laboratory
rollback exercised a drained edge and restart-based recovery.

## Candidate validation on 2026-12-26

Terra 6.1 and the orchestrator completed [REGISTER replay admission
and dual-device validation](docs/replacement-progress.md#register-replay-capacity-and-dual-device-calls).
The linked evidence includes commands, exit codes and the original 502.
The candidate returned 503 locally at capacity and was tested on the
VPS using a simulated push receiver. The ACK release and original push
gateway were restored. The subsequent candidate run above used the
original push gateway.

| Candidate checks | Source | Acceptance |
|---|---:|---:|
| Real-server replay quota checks | 4/4 (100%) | 4/4 (100%) |
| Access, topology and device wire checks | 57/57 (100%) | 57/57 (100%) |
| Private dual-device calls and registration overflow | 10/10 (100%) | 10/10 (100%) |
| **Total for these checks** | **71/71 (100%)** | **71/71 (100%)** |

Forge v0.2.2 formatting, Clippy and 921 Rust tests passed in Linux Docker,
including 18 tests run separately. All 54 evidence audit tests passed.
The 19:33 and 20:04 local Docker reviews recovered zero bytes. The
second review preserved the active suite and shared fixtures.

## Module replacement and private deployment migration

This work is **not ready for a production cutover**. The expanded scope has
its own ledger in [replacement progress](docs/replacement-progress.md). The
earlier table below covers a narrower lab release. Its scores do not carry
over to the replacement roadmap. The current checkout no longer includes the
CI workflow used for the earlier release.

Strict replay is **3/4 (75%), exit 1**. Migration acceptance is **4/4,
exit 0** including [one approved difference](docs/adr/early-cancel.md).
See the [ledger](docs/replacement-progress.md) for scope,
owners, commands, exit codes and previous failures.

- The [basic Compose suite](docs/replacement-progress.md#basic-compose-entry-point)
  passed 14/14 checks in two isolated Asterisk assignments. The table
  below records the earlier basic and transfer checks separately.

| Verified area | Source | Acceptance |
|---|---:|---:|
| Transfer receiver measurements and signaling checks | 100% | 2/2 transfers (100%) |
| Basic Compose lab with Asterisk A and B | 100% | 2/2 assignments (100%) |
| **Total for these four checks** | **4/4 (100%)** | **4/4 (100%)** |

- The [headless Android run](docs/replacement-progress.md#headless-android-bridge-measurements)
  passed 6/6 cases on the deployed ACK release. Both transfers passed all
  12 decoded receiver windows and the 44 audit tests passed. One inbound
  crossed BYE received 403 during attended teardown. All three local BYEs
  completed with 200. No UPDATE rejection appeared on this run.

- The orchestrator verified [Private deployment forwarding and server DND](docs/replacement-progress.md#private-deployment-browser-forwarding-and-server-dnd)
  on the deployed ACK release. Ten private SIP.js cases passed. The
  mute case verified silence, continued reverse audio and recovery in both
  directions. All ten ended with the original extension settings, no
  temporary rules and idle Asterisk. Terra 6.1 reviewed the private source
  and API behavior. The scripts stay ignored.

| Private browser checks on the deployed access profile | Source | Acceptance |
|---|---:|---:|
| Direct calls to both destinations | 100% | 2/2 (100%) |
| Forwarding and original answer | 100% | 5/5 (100%) |
| Server DND with and without Busy forwarding | 100% | 2/2 (100%) |
| Two-way mute and unmute | 100% | 1/1 (100%) |
| **Total for these scenarios** | **10/10 (100%)** | **10/10 (100%)** |

- On 2026-12-26 Terra 6.1, Sol 6.1 and the orchestrator added
  [direct registered WebSocket calls](docs/replacement-progress.md#direct-registered-websocket-calls).
  Alpine `ksip:outbound-f882fe3` passed 35/35 wire cases. Forge passed
  900 workspace tests and 18 separate fixture tests. The release repeated
  the same single approved early CANCEL difference across fresh captures.
  The four supplemental checks below apply to this isolated profile only.
  The private environment still uses a separate access deployment.

| Supplemental area | Source | Acceptance |
|---|---:|---:|
| Direct Outbound negotiation and atomic binding replacement | 100% | 100% |
| Authenticated WS and WSS ownership and disconnects | 100% | 100% |
| Registered transactions and native cancellation | 100% | 100% |
| Live dialog affinity across registration moves | 100% | 100% |
| **Total for this profile** | **4/4 (100%)** | **4/4 (100%)** |

- Sol 6.1 and the orchestrator verified [early CANCEL migration acceptance](docs/replacement-progress.md#early-cancel-migration-acceptance)
  with Kamailio 6.0.1 and Alpine `ksip:prack-media-6ebdf32`. All 84
  validators passed. KSIP forwarded one 180 between 200 CANCEL and
  487 INVITE. The original comparator still reports that discrepancy.
  The project owner's approval applies only to that sequence.
- [Reliable early media](docs/replacement-progress.md#reliable-early-media-on-both-fork-branches)
  passed with either RTPengine branch winning. Both calls released all
  relay sessions. All 889 Rust tests passed. This is a local UDP profile
  with bodyless PRACK. The private edge is unchanged.

- Sol 6.1 and the orchestrator verified [two-backend PRACK](docs/replacement-progress.md#two-backend-reliable-provisional-responses)
  on Alpine `ksip:prack-fork-856433c`. All 883 Rust tests passed.
  The fork probe passed 35 checks across ten flows. Both Asterisk
  winner directions passed with independent captures and zero active
  channels. Strict comparison remains 3/4, exit 1. The early-CANCEL
  difference was subsequently approved. These results concern
  plain UDP signaling, with no changes on the private VPS.

- Sol 6.1 and the orchestrator verified [reliable UDP provisional
  responses](docs/replacement-progress.md#reliable-provisional-responses-and-prack)
  on Alpine `ksip:prack-b2bc844`. Forge and isolated profiles passed
  874 Rust tests. All 46 socket checks, three real Asterisk checks and
  eight concurrent SIPp calls passed. Asterisk ended with zero active
  channels. This profile covers one fixed UDP backend without RTPengine.
  [Strict replay](docs/replacement-progress.md#strict-replay-with-reusable-build-inputs)
  reproduced the early-CANCEL 180 difference on both the reused image
  and the fresh build. Each matched 3/4 and exited 1 before approval.
  No change was deployed to the private deployment.

- Sol 6.1 and the orchestrator verified [durable relay ownership after
  a crash](docs/replacement-progress.md#durable-relay-ownership-after-a-crash)
  on local Alpine `ksip:restart-fb099e3`. All 856 Rust tests passed,
  including 18 isolated tests. All nine live restart checks,
  eight combined reload checks and eight relay fault checks passed.
  Startup counted zero, one and zero retained slots across the initial
  process, SIGKILL recovery and clean reopen. An unrelated call succeeded
  while the original relay still carried audio. A fresh owner required
  confirmed absence. This opt-in profile preserves allocation ownership.
  It cannot restore SIP dialogs or survive complete loss of the store.

- Sol 6.1 and the orchestrator verified [signed routing reload on an
  active media dialog](docs/replacement-progress.md#signed-routing-reload-on-a-live-media-dialog)
  with local Alpine image `ksip:reload-0ffb868`. All 839 Rust tests and
  eight live checks passed. A generation 1 call retained audio after
  generation 2 retired. Both successful calls released their relays.
  This earlier release covered fixed plain UDP media during live reload.
  This run predates the early-CANCEL approval.

- Local `ksip:ng-06141a5` checks for confirmed relay absence after a
  lost delete reply. The [Sol 6.1 implementation and Docker results](docs/replacement-progress.md#lost-confirmation-of-a-successful-relay-delete)
  cover 828 Rust tests (810 regular and 18 isolated), eight NG fault
  checks, eight Asterisk checks and three fork scenarios. Ambiguous results
  still reserve their keys. Those reservations were process-local.
  The strict SIP reference comparison remains 3/4.

- Sol 6.1 and the orchestrator verified native expiry and NG reply
  loss on local `ksip:media-a27b76d`. The [MED-06 and MED-07 evidence](docs/replacement-progress.md#media-session-expiry-and-lost-control-replies)
  covers 817 Rust tests, six fault checks, eight Asterisk media checks
  and seven fork cases. An unanswered delete retains its reservation.
  The following release added reconciliation for confirmed independent sessions.
  The early-CANCEL comparison remains 3/4.

- The private test edge runs `ksip:ack-85625ff` as 10001:10001.
  The previous image `ksip:close-5d7b86d` and its policy are available
  for rollback. Preserve the 65,536-ID journal. On the first run
  the emulator's local push rejection request aborted. The unchanged
  retry passed all six Android cases and both independent audits.
  The [Private deployment evidence](docs/replacement-progress.md#private-deployment-on-the-ack-release)
  records the unexplained abort and a client-side UPDATE 403.
  Asterisk finished with no active calls or channels.

- Sol 6.1 and the orchestrator fixed ACK routing and rejected UDP
  media refreshes in `85625ff`. The orchestrator reproduced both
  failures on the old release, then verified 804 Rust tests, all
  eight Asterisk and RTPengine cases and nine React/SIP.js cases.
  [Results and scope](docs/replacement-progress.md#ack-routing-and-rejected-media-refreshes)
  include the unchanged strict comparison at 3/4. The media gate
  covers a refused SDP change with the existing audio preserved.

- The earlier `ksip:routes-3b39a59` release uses learned routes for
  mixed UDP, TCP and TLS dialogs. The orchestrator verified 769
  regular and 17 isolated Rust tests, 33 proxy checks, seven SIPp
  and Asterisk checks per PBX, and four real calls in the new
  [Asterisk lab](lab/stream-asterisk/README.md). Each call echoed
  three distinct PCMU payloads. All four dialogs cleared. The
  [evidence and limits](docs/replacement-progress.md#learned-routes-across-transports)
  include the earlier fixture failures and unchanged replay gap.

- Sol 6.1 fixed premature TCP and mutual TLS closure in `dc00145`
  and bounded partial upstream responses in `220b72c`. The orchestrator
  reproduced the old failure on both transports. On local verification
  Forge, Clippy, 758 workspace tests, 32 proxy checks, 10 standalone
  checks including SIPp, 19 WS/WSS outcomes and 32 UDP and journal
  regressions passed. The [evidence](docs/replacement-progress.md#reliable-proxy-flow-deadlines)
  covers a fixed trusted peer and synthetic route. The strict early-CANCEL
  replay still differs on one of four traces.

- The previous private release `ksip:close-5d7b86d` ran as 10001:10001.
  It preserved the 65,536-ID journal. This release flushes
  WebSocket Close replies and reports bounded termination categories.
  The orchestrator verified 741 regular and 12 isolated Rust tests,
  19 WS/WSS process outcomes, nine React/SIP.js cases, Chromium media
  through RTPengine and six headless Android cases. One abrupt flow
  termination was observed. The earlier mobile failure remains
  unexplained. See [evidence and limitations](docs/replacement-progress.md#websocket-close-replies-and-transfer-evidence).
- The earlier redirect release kept the access policy unchanged. See the
  [redirect and SIP evidence](docs/replacement-progress.md#bounded-redirection-and-sip-replay)
  and [both phone runs](docs/replacement-progress.md#private-deployment-on-the-redirect-release).
  Rust, TinyGo and C# guests each passed all 15 redirect cases. Sol
  verified both cancellation timings. After ringing, both systems matched
  exactly. Before ringing, the reference suppressed the 180 and KSIP
  forwarded it. The original strict comparison still exited 1. All 61
  validator tests passed. This run predates migration approval.
- On the earlier upstream failure release the orchestrator verified
  724 Rust test executions in Linux
  Docker, eight Compose fork checks, 32 UDP wire cases and 23 reliable
  transport checks. An isolated upstream 503 now produces a clean local
  500 while preserving serial failover and branch ACKs. The strict
  Kamailio comparison remains 3/4. See the
  [release evidence](docs/replacement-progress.md#upstream-503-handling).
  The first phone run stopped at an emulator HTTP abort on push acceptance.
  The unchanged retry and expanded audit passed all six Android cases,
  four incoming sequences and five audio and mute checks. No SignalR errors
  appeared on retry. The phone returned 403 to an early UPDATE and a
  crossed BYE on both runs. Asterisk finished idle.
- In the [earlier chat recovery run](docs/replacement-progress.md#mobile-call-evidence-and-signalr-recovery),
  the orchestrator corrected a stale Firebase credential
  mount in the private chat service. The same six Android cases passed
  with zero SignalR error lines, down from 69. The two transfers had
  matching REFER and 202 pairs. The repeat had no UPDATE or BYE 403.
  Five synthetic audit tests passed in Linux Docker. The original chat
  image is healthy and the temporary diagnostic image was removed.
- The previous release `ksip:history-6e86f04` raised the lab push journal
  limit from 4,096 to 65,536 reservations. The orchestrator
  verified 715 Rust test executions, 17 push wire cases, ten offline checks
  and recovery of 1,048,574 IDs. Browser audio, six headless Android calls
  and five audio and mute checks passed. Asterisk ended idle. Automatic
  reservation retirement is still open. See the
  [release evidence](docs/replacement-progress.md#bounded-push-journal-recovery).
- On `ksip:challenge-98ca22e`, parallel
  forks now return the full authentication challenge set or a cached
  502 when the set exceeds native limits. The prior image dropped a
  challenge in the new SIPp test. The orchestrator verified 709 Rust
  test executions, seven loopback fork cases and seven Compose checks
  in Linux Docker. Browser audio, six Android cases and five media and
  mute checks passed. Asterisk ended idle. An early UPDATE received
  403 and the client logged SignalR errors. The strict Kamailio
  comparison still matches 3/4.
  See [release evidence](docs/replacement-progress.md#forked-authentication-challenges).
- On `ksip:slots-d508e2b`, a new wake
  now requires space for the corresponding cancellation. The orchestrator
  verified 703 Rust test executions, nine push scenarios per guest, six
  offline audit cases, 60 access, topology and parking cases and twelve
  service checks in Linux Docker. Strict SIPp comparison remains 3/4.
  The first Android run failed during the local push accept control
  request. The unchanged rerun passed browser audio, all six Android
  cases and five audio and mute checks. Asterisk ended idle. Intermittent
  control failures, phone 403s and SignalR errors remain open.
  See [capacity evidence](docs/replacement-progress.md#cancellation-capacity-and-offline-audit)
  and the [operator procedure](docs/push-journal.md).
- The previous release `ksip:wake-4e05a8b` changed push handling. A gateway
  reporting no targets now ends ringing with 480. A failed journal write
  returns 503. An uncertain push is never retried. Six gateway checks passed
  with each of two guests, including a process kill and restart. The
  orchestrator verified 697 Rust test executions in Docker, browser audio,
  six Android cases and five media and mute checks. The strict reference
  traces match 3/4. The phone still sent two 403 responses and the app
  logged SignalR errors. See [commands, ownership and limits](docs/replacement-progress.md#push-outcomes-after-ringing).
- On the previous release `ksip:eligible-ecb7735`, after reproducing a silent
  timeout when every mobile Contact excluded INVITE, the orchestrator
  added a transaction-bound 480. The new Docker release passed 677
  ordinary tests, ten device cases each with two guests, ten live
  and ten late fork cases and sixteen typed checks. Eleven access and
  WS fixtures plus five RTPengine tests passed, for 693 Rust tests.
  The current Wasmtime host passed the Rust, Go and C# guest checks.
  Access, topology and parking passed 60/60. Services passed 12/12.
  Browser audio, all six Android calls and five bidirectional audio and
  mute checks passed with the original private test harness. Asterisk
  ended idle. SignalR errors, phone 403s and a strict SIPp difference
  remain. See [release evidence](docs/replacement-progress.md#no-eligible-mobile-destination).
- The orchestrator verified `ksip:prefs-2fe4bee` locally in Linux
  Docker. The registration owner and orchestrator preserved q values
  and method restrictions from WS ingress through branch commit.
  Forge passed 677 ordinary tests, 10 access and WS fixtures, five
  RTPengine tests and the separate deferred cleanup fixture. All nine
  measured owner counters settled to zero after four signed reloads.
  Two policy builds each passed ten live and nine device cases. Access,
  topology and parking passed 60/60. The services probe passed 12/12.
  Strict comparison matched 3/4. See [evidence and limits](docs/replacement-progress.md#contact-preferences-and-settled-resource-checks).
- The previous private lab ran `ksip:live-45b7cf4` with live and late two-phone
  authorization enabled. The orchestrator passed 674 ordinary Docker Forge
  tests and 15 separate fixtures. Both guest builds passed eight live
  fork cases, including crossed answers and a three-phone limit. The
  first private run passed browser audio and five of six Android cases.
  Push rejection timed out. A later run with timing diagnostics passed
  all six cases and five audio and mute checks. Asterisk drained to zero
  calls. The strict SIPp comparator still matches three of four traces.
- The previous private lab ran `ksip:offline-baf136b` with the unchanged access
  component. The device owner and orchestrator pinned one offline phone
  by the latest confirmed registration, independent of disconnect order.
  Docker Forge checks passed 669 regular and 14 fixture tests. The
  release passed six device cases with each of two guest builds, ten
  late-fork cases, sixteen typed checks, and a 12-call reload and
  quota recovery test. REST, PostgreSQL and MariaDB probes passed.
  Browser audio and all six Android cases passed with five media and
  mute checks. During attended transfer the phone replied 403 to an
  incoming BYE while its own two BYEs received 200. A diagnostic rerun
  confirmed the crossed BYE and an early UPDATE both received 403 on
  the consultation leg. The expanded Docker access, topology and
  parking gates passed 60/60. SignalR errors remain. The strict SIPp
  comparison still matches 3/4 traces. See
  [release evidence and open requirements](docs/replacement-progress.md#choosing-one-offline-phone).
- Previous browser-edge release candidate `ksip:late-a4962e4` supports
  a second authenticated mobile device while the first branch rings.
  The optional policy must grant the branch. The Docker release passed
  668 ordinary tests and 14 separate fixtures, 13 forced race cases,
  nine late-fork cases with each of two policy builds, an additional
  three-device limit check and the 16 earlier typed continuation checks.
  The private edge ran this image with `ksip:typed-2a99c16`
  and the previous guest available for rollback. After credential refresh, the
  unchanged browser audio and six headless Android cases passed. The
  phone still returned 403 to an early UPDATE and logged SignalR errors.
  Asterisk finished with zero active channels and calls. See the
  [release and race evidence](docs/replacement-progress.md#second-mobile-branch-on-a-ringing-parked-call).
  This covers a two-device access call. General N-way additions to
  ongoing dispatcher or media forks and multiple initial push targets
  remain open.
- The runtime, guest, conformance and wire owners and the orchestrator
  added optional typed Wasm admission and registration resume for one
  mobile binding. The host rejects an incompatible signed callback before
  publication. Clean `2a99c16` passed format, strict Clippy, 673 tests,
  16 typed wire checks and 58 WS access, parking and topology checks.
  The expanded held-decision fixture passed 8/8 twice. Real PostgreSQL,
  MariaDB and REST probes passed. Both SIPp suites passed 5/5. Strict
  replay still matches 3/4 traces because KSIP forwards an eligible
  INVITE 180 after CANCEL 200 that the reference suppresses.
  The previous private release was `ksip:typed-2a99c16`, with
  `ksip:typed-5dbc748` available for rollback. The first run lacked
  Android inbound audio reports before either transfer. An isolated
  repeat passed browser audio, all six Android cases and five audio
  and mute checks without test changes. The early UPDATE 403, client
  SignalR errors and intermittent startup remain open. See the
  [release evidence](docs/replacement-progress.md#typed-deployment-and-reload-validation).
  Guest deadlines, rearming and terminal events remain open.
- The parking owners and orchestrator fixed a missed registration during
  offline authorization. The prior logic returned 403. The new path
  connects one eligible device without a push. Clean `2a6a655` passed
  670 tests, strict Clippy, format, the Alpine build and 68 release
  wire scenarios. The expanded `b6dbf44` fixture passed 5/5 three times.
  On that earlier private deployment, browser audio and all six
  headless Android scenarios passed. The phone still rejected an early
  UPDATE, and client SignalR errors remain. See the [race evidence](docs/replacement-progress.md#registration-during-offline-admission).
- The parking owners and orchestrator added a second Wasm policy check
  before delivering a woken mobile call. Clean `3b81ddd` passed format,
  strict Clippy, 669 tests, the Alpine build, 3 Wasmtime classifications
  and 23 real-process parking scenarios. On that earlier private build,
  browser audio and all six headless Android cases passed.
  The phone returned 403 to an early UPDATE during attended transfer.
  Both hangups succeeded and Asterisk finished with zero active channels
  and calls. See [evidence and scope](docs/replacement-progress.md#mobile-resume-authorization).
- The transaction owners and orchestrator bounded the wait for a
  missing INVITE final after CANCEL. Clean `9021549` passed 666 tests,
  strict Clippy, format and the Alpine build with Docker Forge v0.2.2.
  The single-branch call timed out at 32.013 s. With two real RTPengine
  branches, the `d4d38cb` probe got one 408 at 32.005 s and confirmed
  both relay sessions disappeared. All seven fork media scenarios passed.
  The [current results](docs/replacement-progress.md#cancel-timers-and-the-reference-trace)
  include access 22/22, topology 23/23, C# proxy 26/26 and both SIPp
  suites 5/5. Strict comparison remains 3/4, exit 1. The early-CANCEL
  180 was forwarded within 0.212 ms by KSIP and suppressed by Kamailio.
  The private VPS was not updated for this run.
- The C# SDK now supports a separate opt-in UDP proxy profile. The
  orchestrator verified clean `43af689` with Linux Docker and Forge
  v0.2.2. Formatting, strict Clippy, 662 tests and the multistage
  Alpine build passed. With the updated ingress capture in `6445af4`,
  both Asterisk targets, serial failover, fork handling and two
  denied calls passed 26/26. The diagnostic profile passed 7/7.
  See the [commands and limitations](docs/replacement-progress.md#c-proxy-acceptance).
  These SDK checks do not change the outstanding reference replay group.
- Clean `2066062` passed formatting, strict Clippy and 661 tests through
  Forge in Linux Docker. The topology wire suite passed 23/23, including
  two live dialogs after transaction expiry and refusal of wrong-dialog
  routes and loops. The regular access suite passed 22/22. The live
  `early-loser` test in `72a4145` confirmed that cancelling an active
  early stream left the other branch's media intact.
  The next acceptance gate is the early-CANCEL
  reference difference. At `26a155c`, both SIPp probes passed 5/5 but
  the strict comparator exited 1 with 3/4 traces matching. KSIP
  forwards an intervening 180 that the reference suppresses.
- Clean `26a155c` passed formatting, strict Clippy and all 660 Forge tests
  in Linux Docker. Six real RTPengine scenarios passed, including tagged
  183 audio before the final response and a delayed offer answered in ACK.
  These are separate opt-in UDP profiles. See the [media ADR](docs/adr/rtpengine.md).
- `9c4ff65` exercised old and new owner/replica pairings, rollback and
  checkpoint rejection against `f8b8dbc` and `26a155c`. The separate
  rolling drain gate passed six milestones. The paired cluster requires
  both processes to restart during upgrades.
- Clean `6286a1b` passed formatting, strict Clippy and all 650 Forge tests
  in Linux Docker. The [fork media lab](lab/media-fork/README.md) ran the
  same server code built at `f8b8dbc`. All four scenarios passed against
  RTPengine, including overlapping answers, a late second 200 after CANCEL
  and independent teardown. The opt-in profile requires two trusted direct
  SIP endpoints. It does not enable forked WebRTC or downstream proxies.
- Clean `6895c92` passed Linux Docker formatting, strict Clippy and
  631 standard tests with Forge 0.2.2. All 13 component and relay tests
  passed separately. The Alpine binary passed 73 process scenarios
  across access, topology, parking, signed reloads and two registrars.
  A follow-up run added a 74th case for crossed BYEs with private Via
  restoration. The rolling upgrade lab passed all six milestones.
- Two KSIP processes on one host passed authenticated remote delivery,
  late registration, cancellation, owner failure and fenced restart.
  Identical peer heartbeats now preserve the committed view. Separate
  UDP proxies passed a rolling upgrade and rollback with the same ABI.
  Neither lab transfers live calls to a new owner after a crash.
- The earlier private run used the non-root Alpine build of `6895c92`.
  Browser audio and all six headless Android cases passed. Asterisk
  finished with zero calls and channels. During attended transfer,
  both BYEs sent by the phone received 200. The 491 seen on `db4dc57`
  did not recur. The phone still rejected the incoming BYE with 403.
  Earlier runs also showed intermittent audio loss and a rejected early
  UPDATE.
- Chromium and a synthetic PCMU peer exchanged audio via KSIP and
  RTPengine at `5a77aa2`. The two-Asterisk lab and the browser media
  lab exercise separate paths.
- Signed generation recovery, the CDR outbox and received-tuple registration
  have scoped single-owner evidence. Recovery relies on external fencing.
  The outbox requires reconciliation after an uncertain write.

Open gates include the strict post-CANCEL 180 replay difference, broader
topology protection, early media and late SDP offers answered in ACK
and rolling recovery of clustered state across versions.

## Initial lab release (historical)

The first release is a thin, independently implemented proxy and registrar.
This table measures the requested implementation and lab scenarios. The
[roadmap](ksip-plan/docs/07-roadmap.md) and
[test catalog](ksip-plan/docs/08-testing.md) also cover production migration
and release hardening beyond these checkpoints.

Each row has four equally weighted checkpoints, listed in order. A checkpoint
earns 25 percentage points for reviewed source and separately 25 points for
passing tests of that behavior in Linux Docker. The total is the mean across
12 rows, or completed checkpoints divided by 48. These counts measure scope
coverage, without estimating hours or production readiness. A phase requires
its full roadmap gate regardless of the percentage.

| Area | Source code | Acceptance | Checkpoints |
|---|---:|---:|---|
| Build and operations | 100% | 100% | Locked Forge workspace, non-root Alpine image, CI checks, colored console logs |
| SIP and UDP | 100% | 100% | Bounded codec, negative corpus and fuzz smoke, SIPp health lab, structured address and framing coverage |
| Component host | 100% | 100% | Typed scoped context, isolated instance and budgets, cross-language conformance, live routing and interruption |
| Rust SDK | 100% | 100% | Mockable request API, component build without ambient I/O, host conformance, routed SIPp scenarios |
| Go SDK | 100% | 100% | Mockable request API, component build without ambient I/O, host conformance, routed SIPp scenarios |
| C# SDK | 100% | 100% | Mockable request API, component build without ambient I/O, opt-in clock host conformance, routed SIPp scenarios |
| Transactions and Asterisk | 100% | 100% | INVITE and non-INVITE timers, ACK and CANCEL races, forks and aggregation, two-PBX calls and failover |
| Registration and transport | 100% | 100% | Digest and relay authorization, contacts and expiry, dialog route sets, TCP and TLS health with fixed UDP DNS pinning |
| Configuration and lifecycle | 100% | 100% | TOML and schema, generation pinning and live swaps, safe fallback and recovery, rollback and named-service revocation |
| Named services | 100% | 100% | PostgreSQL, MariaDB, REST, bounded continuations and cancellation |
| Browser and media | 100% | 100% | SIP.js React over WS/WSS, browser calls, RTPengine offer/answer/delete and mute, second leg after Asterisk answer |
| Call features | 100% | 100% | Forwarding, do not disturb, attended transfer, unattended transfer |
| **Total** | **100%** | **100%** | **48 source and 48 acceptance checkpoints** |

## Evidence log

Rust checks run inside ksip-dev:0.2.2 and its SDK derivative. The installer
verifies the 0xtlt/forge v0.2.2 archive. Initial bootstrap checks used an
existing development image and were repeated in KSIP containers.

| Owner | Check | Result |
|---|---|---|
| Build | `docker build --target dev -t ksip-dev:0.2.2 .` and `docker build -t ksip:phase01 .` | Exit 0. Rust 1.99.1, Forge v0.2.2, musl and WASI p2 targets. Initial health-only Alpine image runs as 10001:10001. |
| Orchestrator | `forge fmt --all -- --check`, `forge test --workspace --locked`, `forge clippy --workspace --locked --all-targets -- -D warnings` | Exit 0 with Wasmtime 48.0.12. All 15 passed, six parser, three runtime, five server unit tests and one subprocess suite. |
| SIP | `forge run --release -p ksip-sip --example parse_bench` | Exit 0. Initial parser single run, 100,000 synthetic parses in 272 ms. No throughput guarantee. |
| UDP | `docker compose -f lab/sipp/compose.yml up --build --abort-on-container-exit --exit-code-from sipp` | First run failed on line endings. Corrected runner exited 0, three OPTIONS 200 and three 483, six socket probes including ACK silence and recovery. Lab removed. |
| UDP | `forge test --locked -p ksip --test console` | Exit 0. Five process launches covered default, always, auto with piped stderr, never and NO_COLOR. Verified UTC microseconds, colors on real traffic and clean shutdown. Initial Compose stop required SIGKILL. After signal handling both SIGTERM and SIGINT exited 0. |
| Rust SDK | `forge test --locked --manifest-path sdks/rust/Cargo.toml` and `sh sdks/rust/build.sh` | Exit 0, three mock tests. Initial WASI p2 guest failed host linking on wasi:io/poll. Rebuilt for wasm32-unknown-unknown and componentized with wasm-tools. |
| TinyGo | `docker run --rm -v "$PWD:/work" ksip-go-sdk:0.1` | Exit 0. Two native tests. Named variant fixed Go generation. wasm-unknown eliminated WASI imports. Explicit handle release fixed a live resource-lifetime failure. This target requires disposable guest instances. |
| Runtime | `forge run --locked -p ksip-runtime --bin conformance -- artifacts/rust.wasm artifacts/go.wasm` | Exit 0 on Wasmtime 48.0.12. Each guest returned 200 for OPTIONS and 405 for UNKNOWN, trapped, recovered to 200 and rejected schema 0. No WASI permissions. |
| Runtime | `forge audit` and `forge audit --lockfile sdks/rust/Cargo.lock` | Initial runtime audit failed. Updated native lock reported zero vulnerabilities and one chrono maintenance warning. Rust guest lock reported zero warnings and vulnerabilities. |
| C# | .NET 10.0.100 native mock runner in Linux Docker | Three mock checks passed. Generated C# WIT bindings alone do not count as a working component. |
| Build | Clean source archive of 870b967 | Docker builds, native suites, conformance and local SIPp passed. Build layers and dependency caches reused. |
| Build | Clean source archive of afed509, commands in README | Exit 0. Alpine x86-64 image 30,815,491 bytes, UID 10001. Both Rust and Go test and regular components rebuilt, phase 2 and fixture-exclusion conformance passed. 20/20 native lab and 42/42 routing lab cases passed. Compose cleanup exited 0. These are local runs of CI commands. |
| Orchestrator | Forge workspace format, tests, strict Clippy and audit at afed509 | All exited 0. 29 tests passed. Replaced chrono with time. Audit reported 142 packages, zero warnings and vulnerabilities. |
| Config | `forge test --locked -p ksip-config` | Exit 0. Five tests cover the fixed application schema, guest snapshot, host-only settings, bounds, symlinks and FIFOs. No general schema engine. |
| SDKs | `forge run --locked -p ksip-runtime --bin conformance -- --phase2 artifacts/rust.wasm artifacts/go.wasm` | Exit 0. Header lookup, private edit visibility, denied edits, invalid status and reason, loop and recovery passed for both. Production conformance separately verified test-only methods return 405. |
| C# | Pinned .NET AOT followed by wasi-virt and wasm-tools validation | The raw artifact was denied due to WASI imports. A composed no-WASI build hit the fuel limit during GC initialization. Higher limits in an isolated diagnostic exposed a monotonic clock requirement. |
| Runtime | `conformance --csharp artifacts/csharp-clock.wasm`, b42859a | Exit 0 in a non-root, network-disabled Alpine container with 512 MiB and two CPUs. Default rejection and five opt-in checks passed, including trap recovery and invalid initialization. Nine runtime tests passed. Only monotonic time and resolution are enabled. The separate limits of 128 MiB, 100M fuel and 500 ms are experimental. |
| Config and SIP | Forge package tests and strict Clippy, 96de131 and 394b21a | Exit 0. Eight configuration tests, eleven SIP tests. Covers restricted profiles, host-only proxy settings, Via processing, Max-Forwards and branch-specific ACK/CANCEL generation. |

### Single-upstream milestone

The following network results apply to the first integrated Alpine image,
`ksip:lab` ID prefix `4f9b981bcc5a` (31,161,885 bytes). The image was built
from the development tree. Recheck the committed tree after transaction
review fixes. The laboratory uses static peers on an internal network.

| Owner | Check | Result |
|---|---|---|
| Orchestrator | Clean source archive of 8c1c8d4, existing SDK artifacts, Linux Docker | Exit 0. Forge format, strict Clippy, 55 workspace tests, proxy and C# conformance. Audit reported zero findings for 143 packages. |
| SDK | Rust proxy guest b7a0c14 | Four native SDK tests passed. Validated Wasm. Real Wasmtime checks accepted the exact primary and group URIs, rejected relay outside proxy mode, denied an unknown user and detected a guest trap. |
| Orchestrator | Routing Compose regression on the stateful image | 42/42 passed, Rust and Go. Both listeners stopped cleanly. |
| C# | Fresh .NET build, pinned WASI SDK and wasi-virt, packaged SIPp lab | Strict startup exited 1 with the expected linker denial. Clock profile exited 0, 7/7 checks including SIPp OPTIONS, UNKNOWN, trap and recovery. This profile cannot relay or apply edits. |
| Transactions | `forge test --locked -p ksip-transaction` | Initial 11 deterministic tests passed. Timer C and late-success follow-up at 8c1c8d4 passed 12. Review identified further Via, merged request and ACK matching cases. |
| Build | Asterisk lab, separate runs to A and B | First packet capture read lagged the last two calls. With immediate capture, 7/7 passed for A and 7/7 for B. Each run covered answer/ACK/BYE, busy/ACK, cancellation, direct PCMU echo and one captured downstream INVITE branch per call. No INVITE to the unselected PBX. |
| Fault lab | SIPp UAS and synthetic client | Exit 0, 5/5 checks including readiness, retransmission, early cancellation, crossed CANCEL and 200, and a silent upstream timing out after 32 seconds. |
| Transaction review | 22b2667 with independent tests at 009d41d | 13 engine and nine independent regression cases passed. Reordered Via parameters retain hop identity. Altered Via chains, merged requests, and wrong-tag failure ACKs no longer affect the matching transaction. |
| Build and orchestrator | Image built from a clean archive of 2ca96d4, ID prefix `2873702a13b3`, 31,169,242 bytes | A and B again passed 7/7 each. C# passed 7/7. The stricter Via check exposed a broken fault fixture that copied CANCEL headers into an INVITE 487. |
| Fault lab | Corrected SIPp UAS at 6949da3 on `2873702a13b3` | All 5 checks passed after restoring the caller Via in 487 and waiting for capture visibility. Observed 3, 2, 2 and 7 upstream INVITEs in retransmit, cancellation, crossed 200 and timeout respectively. Each had one logical branch. |
| Transaction review | 00421e1 and 82a7535 | 13 engine tests and 13 independent edge tests passed. Added in-dialog Contact target and extra Route checks for both ACK and BYE. |
| Orchestrator | Clean archive of 3cc9374, Docker build and Compose labs with existing proxy guest | Image c9d4bdb93972, 31,175,766 bytes. Asterisk A and B each reported 7/7, and the fault suite reported 5/5 with pinned dialog targets. A and faults exited 0. B reported zero failures in saved JSON and logs. The session was interrupted before its exit code was collected. |
| Registrar | 8b5b691, Forge test and strict Clippy for ksip-registrar | Exit 0. Seven tests passed for atomic updates, ordering, expiry, bounded sequence history, wildcard removal, limits and malformed requests. Only repository source credited pending live registration. |

### Two-target routing and authenticated registration

| Owner | Check | Result |
|---|---|---|
| Transactions | Forge test and Clippy, b0aaa16 and b7c2899 | Exit 0, 19 engine, 13 edge and 11 fork tests. Verified delayed global rejection, alternative success, sibling cancellation, timeout aggregation, and no late negative after an accepted branch. The two-target limit and supported selection rules are documented in [the decision record](docs/adr/proxy-groups.md). |
| Build and orchestrator | Asterisk group Compose test, images 16584a77089c and efc9cfe880c5 | Exit 0, 4/4 each. Captures verify A returned 503 before the INVITE to B. One distinct INVITE branch at each PBX, ACK to both and BYE to B. |
| Fault lab and orchestrator | Fork Compose test, same images | Exit 0, 6/6 each with controlled UDP peers. Denial without retry, explicit 503 retry, sibling cancellation, two answers with separate ACK/BYE exchanges, and combined negative response. |
| Registrar and orchestrator | Registrar lab with efc9cfe880c5, 31,456,239 bytes | The read-only volume initially prevented the guest mount. After preparing its mount point, both clients exited 0, 11/11 each. Verified 401 challenge, SHA-256 authorization, cached retransmission, queries, replay rejection, wrong credential, identity and Contact mismatch, stale sequence, expiry of contact and nonce, and wildcard removal. Volume and network removed. |
| Orchestrator | Source archive of 25d4538 and existing location and trap fixtures in Linux Docker | Format check found one SIP import ordering issue and a trailing blank line. After Forge formatting that package, workspace format, strict Clippy, 116 tests, location conformance and audit exited 0. Audit found no warnings or vulnerabilities in 164 packages. Five framing tests included. |

### Registered calls and transport review

| Owner | Check | Result |
|---|---|---|
| Orchestrator | Clean source archive of e02135f, Linux Docker Forge workspace checks | Exit 0. Formatting, strict Clippy, 118 tests, real proxy and C# guest conformance, audit of 164 packages passed. |
| Orchestrator | Packaged console review of dd07f10, Asterisk group suite | Exit 0, 4/4. Raw server output included UTC microseconds, green INFO, cyan SIP, blue INVITE, sizes and durations. No SIP URI or authentication data in the sampled records. |
| Runtime | 5d8595f guest header protection | Ten host tests passed. Authentication and challenge headers are blocked to guest reads and edits. |
| Transactions and SIP | 693b9f1, f4a7214 and 1f4cdbb | 49 transaction and 22 SIP tests passed. The URI parser checks ports, IPv6, escape sequences and bounded parameters. The timer benchmark in the transaction ADR measures an idle synthetic workload only. |
| Orchestrator | Clean source archive of 2bed4f5, `forge fmt --all -- --check`, strict workspace Clippy and `forge test --workspace --locked` | Exit 0, 145 tests. Optional `ksip-transport --features dns-hickory` passed 17 tests including seven DNS cases, with strict Clippy. The location guest passed four separate SDK tests. Proxy and C# component conformance passed with prebuilt guest artifacts. `forge audit` checked 211 packages, zero warnings or vulnerabilities in the bundled database. |
| Orchestrator | Docker image bf4301cb7f9a, 33,668,888 bytes, packaged with Forge v0.2.2 and Alpine | Exit 0. Asterisk A and B 7/7 each, group 4/4, fault injection 5/5, forks 6/6, Rust and Go routing 42/42, C# 7/7. Two-client registration 22/22. |
| Runtime and UDP | Registered call lab, same image, 166bbce | Exit 0. Two authenticated bindings, 100 then 180 then 200, proxy Record-Route, ACK and BYE/200 after the caller binding expired. Unregistered, foreign, spoofed and expired calls denied. Bob observed zero further INVITEs. Authorization relies on a matching registered UDP endpoint in an isolated network. No INVITE challenge or media check. |

### Phase 4 gate

| Owner | Check | Result |
|---|---|---|
| Stream lab and transport | `sh lab/stream/run.sh` scenarios on bf4301cb7f9a | 10/10. SIPp 3.7.3 completed TCP but failed TLS writes against KSIP and a separate OpenSSL server. Checksum-pinned SIPp 3.7.9 completed TLS. Independent Python clients verified hostname, CA and client certificate rejection, ACK silence, fragmented and combined frames, invalid lengths, deadlines and recovery. Local health only. |
| Runtime | `failure_conformance` and registered guest failure, 9f8b51d and 53111c1 | Real Wasmtime trap. After correcting a test health URI, admitted INVITE returned 100 then 500. Spoofed caller received 403 without 100. Bob observed zero INVITEs. Health returned 200 before and after. |
| UDP and orchestrator | Rebuilt clean 4a11813 after separating the ingress loop and timers | Asterisk group 4/4, zero late or lost completions, queue overflows or send errors. |
| Orchestrator | Clean 53111c1 archive, image 8eb7705d6ff4, 33,664,473 bytes | Exit 0. Workspace fmt, strict Clippy and 148 tests, optional transport tests 20/20, proxy and C# guest conformance, audit of 211 packages with no findings. Both registered calling modes passed. The first stream reproduction regenerated the CA after server startup. With `run --rm --no-deps probe` in c99e241, the same image passed 10/10. |
| DNS | b305cfa, `forge test --locked -p ksip-transport --features dns-hickory` | Seven selector tests and one synthetic UDP nameserver test passed, including aggregate deadline. No system DNS or public network used. |

The phase 4 acceptance gate passed for isolated registered UDP calls using a
single pinned Record-Route, plus local TCP and mutual TLS framing. The
subsequent live DNS check is restricted to an explicitly authorized UDP
upstream. It does not cover DNS refresh or proxying calls on TCP or TLS.

### Fixed UDP DNS selection

| Owner | Check | Result |
|---|---|---|
| Transport and orchestrator | e975ff1 and bc661db, Docker Forge fmt, strict Clippy, DNS transport and server tests | Exit 0. 23 optional transport tests and four binary tests. Stale shared build output initially hid a media method. Rechecking with fresh source timestamps passed. Release builds touch workspace inputs before Forge to handle older archive timestamps. |
| Transport | 0e628ee, `sh lab/dns/run.sh` on 973502f8601a | Exit 0. A 15-second SRV/A selection admitted a SIPp call. After expiry a new call received 503 and BYE for the first call got 200. Capture showed one logical INVITE. A different private A record prevented startup. |

### Dialog refresh and routing lifecycle

| Owner | Check | Result |
|---|---|---|
| Transactions and SIP | Asterisk re-INVITE lab, 62cc6f5 then 3b4a8b4 | Initial SIPp exit 255. Asterisk answered but KSIP dropped its host-only Contact. The regression failed before the fix. After the fix, image 238563f800b0 completed one real call, zero failures. Capture checks passed for both INVITEs, both ACKs and BYE on the same target, distinct branches and SDP. The probe also needed a fix to parse SIPp timestamps. See [limits](docs/adr/dialog-refresh.md). |
| Orchestrator | Clean 25f8ba1 archive using Docker Forge v0.2.2 | Exit 0. Formatting, workspace strict Clippy, 169 tests, 20 optional-feature transport tests, strict transport Clippy, real guest generation integration 1/1, proxy and C# conformance, and audit of 211 packages passed. Prebuilt guest components used. |
| Runtime and configuration | 03c09e0, 037109f and 077266d | Generation tests check invalid initialization, stale activation, incompatible state and lease retention up to four generations. Config 18/18 including signature, digest, world, schema and fallback grant checks. |
| Lifecycle lab | 037b1b9, `sh lab/lifecycle/run.sh` scenarios on b1bbfe7a085a | First manual run exceeded the SIPp fixture watchdog. Automated fresh-volume run exited 0. Gen 2 activated during an answered call. Fresh INVITE received 403, original retransmit retained 200, ACK/BYE succeeded. Unsigned and stale candidates were rejected. Signed gen 3 rollback restored routing. Two upstream call IDs with one branch each. Gen 1 retired after retention, same server process. The same image passed the fork 6/6, routing 42/42 and C# 7/7 regressions. |
| Transactions and runtime | 21706ca and 453bec3 | 62 transaction tests after the Contact correction, 11 runtime tests, strict Clippy and compiled trap classification passed. Recovery eligibility requires an on-request unreachable trap. Explicit refusal, fuel, epoch, initialization trap and invalid outputs are ineligible. |

The phase 5 swap gate passed for the fixed upstream profile. The [policy](docs/adr/signed-reload.md)
documents trust and recovery constraints. Generation state is process-local.
The separate named-service revocation check is recorded below.

### Precommit recovery

| Owner | Check | Result |
|---|---|---|
| Orchestrator | Clean 81acc1b source archive, Docker Forge locked workspace checks | Exit 0. Formatting, strict Clippy, 171 workspace tests, 20 optional transport checks, real guest generation test, failure classification, proxy and C# conformance and audit of 211 packages passed. The guest inputs were prebuilt. |
| Build and UDP | `sh lab/recovery/run.sh` scenarios at 0607248 with image 10080e6c135f, 33,823,981 bytes | First signer setup failed on a CRLF script. The LF rerun passed. No consent returned 500 on a trap, untrusted ingress was denied and a signed explicit refusal remained 403. A signed approved trap started one fallback. A subsequent swap preserved the transaction, ACK and BYE. The capture had one upstream INVITE packet and one branch, with no denied call delivered. No process restart. |

### Phase 6 named services

| Owner | Check | Result |
|---|---|---|
| SDK, runtime, transaction and broker | af529d1, 108536b, cf32bef and 06d99fa | Five Rust fixture tests, 13 runtime tests and nine broker tests passed. The guest conformance process checked three named services, protected continuations, failures, unknown service and nested suspension rejection. Broker tests covered quotas, malformed responses, cancellation and timeout. |
| Orchestrator | Clean 1a015d7 archive, Docker Forge workspace checks and Alpine build | Exit 0, image 539e9fb9d9a8, 33,967,713 bytes. 194 workspace tests, 20 transport tests with optional DNS, fmt, strict Clippy and audit passed. Explicit real-artifact tests for generation retention and executor identity passed separately. Prebuilt service, trap, proxy and C# components passed conformance. No findings in 212 locked packages using the bundled database. |
| SIP lab and orchestrator | `sh lab/services/run.sh` on f4ee8e8e6b36 then 539e9fb9d9a8 | Exit 0, 12/12 each. SIPp completed three calls. Three denials, two pending retransmissions with a single lookup, responsive OPTIONS, CANCEL before late result, timeout 504, backend error 503 and malformed proposal 500. One captured downstream branch per allowed call. Read-only SQL users could not INSERT. Real outages returned HTTP 503. Two completed SELECTs per database during the SIP run and five REST lookups. |
| Runtime and orchestrator | `sh lab/service-swap/run.sh`, 5938676, image 539e9fb9d9a8 | Exit 0. The controlled HTTP response waited 661 ms. Signed generation 2 activated before release. The old call resumed and completed ACK/BYE. A new call got 403. Exactly one service request and one upstream INVITE. |

The phase 6 gate covers one read-only lookup per initial trusted INVITE.
KSIP connects to fixed HTTP adapters. The SQL connections are in the adapters.
No direct SQL, durable writes, arbitrary URLs or general service access.

### Live service revocation

| Owner | Check | Result |
|---|---|---|
| SIP and orchestrator | cc2ae15 and e0dba4d, Docker Forge Clippy and focused tests | Exit 0. Two focused tests for held reads, new submissions, identity checks and single completion. The shared-target run had a transient doc-test failure. A separate locked doc-test run exited 0. |
| Orchestrator | Alpine image 41c7b5866794, `sh lab/service-swap/run.sh revoke` and baseline | Both exit 0. The same service guest was signed again for generation 2. SIGUSR1 revoked lookups while generation 1 had an outstanding read held for 1,154 ms. Both calls received 403, one lookup occurred and the upstream recorded zero packets. The control held for 525 ms, completed the first call with a single INVITE, then denied the next call under the denial guest. |

Revocation is process-local for named lookups. It cannot recall sent
bytes or revoke a signing key. See the [operator policy](docs/adr/signed-reload.md).

### Phase 7 media and browser interop

| Owner | Check | Result |
|---|---|---|
| Orchestrator | bc661db archive in Docker with Forge 0.2.2, prebuilt SDK artifacts | Exit 0. Formatting, strict workspace and all-feature server Clippy, 222 workspace tests and 23 optional DNS transport tests. The three ignored tests passed separately using real artifacts. Service, failure, proxy and C# conformance passed. Audit of 225 locked packages returned zero findings in the bundled DB. |
| Engine and host | 59c80bf and 7959a3e, Forge transaction, media and server checks | Exit 0. 73 transaction, five media client and 42 server checks. Staged offer and answer, deferred cleanup, cancellation, stale completion, forbidden early SDP and ACK payload coverage. |
| Media lab | f8497d8, `sh lab/media/run.sh` on 4ad6bc4fc400, 34,231,643 bytes | First run 4/7. The five-second probe stopped before negative transaction expiry. Rerun 7/7, exit 0. Captures verified one branch per call, SDP relay addresses, PCMU echo across four directed legs and one NG delete per session. Rejection and cancellation deleted at 32.010s and 32.022s after the final response. |
| Browser team | `sh lab/browser/run.sh basic` on af1e049c4cb3 | Exit 0, 2/2 Chromium calls, WS and WSS. Each registered two SIP.js users, exchanged bidirectional audio, muted the caller, measured sustained silence at the receiver, resumed audio and ended with BYE. An earlier run misidentified the 401 ACK. A subsequent call failed to answer on both transports before a passing rerun. The cause of that failure is unconfirmed. |
| Orchestrator | `sh lab/dns/run.sh` against 4c879d2f680b built from 0e628ee | Exit 0. Established dialog survived TTL expiry, fresh request denied, one INVITE captured and mismatched startup refused. |
| Orchestrator | Media-enabled 4ad6bc4fc400, Linux integration reruns | Exit 0 for `lab/routing` (42 cases), C# (seven cases), Asterisk A and B, group, refresh, faults, forks, all three registrar labs, streams, lifecycle, recovery and services. The standalone SIPp Compose build passed too. A second media run passed 7/7, measuring deletes 32.002s and 32.011s after negative and cancelled calls. |
| Orchestrator | `sh lab/service-swap/run.sh revoke` and control with the media-enabled build | Under concurrent Docker builds the HTTP fixture's old 1.65s cutoff elapsed while the driver was reading the revocation log. Extended the late-response observation window only. Native two-second timeout and mandatory 403 are unchanged. Both reruns exited 0 with holds of 1,319 ms and 503 ms, zero and one upstream INVITE respectively. |

Browser media uses Asterisk WebRTC. RTPengine was tested separately with
single-stream PCMU on UDP. No browser-to-RTPengine or NAT traversal claim.
Failed answer rewriting can retain an accepted leg for up to one hour.
See the [media decision](docs/adr/rtpengine.md).

### Combined browser acceptance and final verification

| Owner | Check | Result |
|---|---|---|
| Browser and edge | 701bc87, 5db6159 and 80ec241, `KSIP_BROWSER_IMAGE=ksip:browser-next sh lab/browser/run.sh all` | Exit 0 on f4dc17611507. Nine of nine passed. Earlier missed calls correlated with a SIP.js parse error and digit-leading Docker hostnames in From and Contact. A stable Asterisk hostname fixed the fixture. The client now checks ACK after the successful INVITE response separately from the authentication challenge. |
| Orchestrator | Clean Git archive e3d0f8b, `docker build --build-arg KSIP_FEATURES=browser-edge -t ksip:browser .`, `sh lab/browser/run.sh all` | Exit 0 on f3472dc7819b, 34,916,667 bytes. Freshly rebuilt and validated Rust guest, four SDK tests, non-root read-only runtime check and 9/9 browser tests passed. WSS certificate and source ACL checks passed. No project containers, network or secret volumes remained after teardown. |
| Orchestrator | Clean archive e3d0f8b, Linux Docker Forge 0.2.2, `forge fmt --all -- --check`, `forge clippy --offline --locked --workspace --all-features --all-targets -- -D warnings`, `forge test --offline --locked --workspace` | Exit 0, 229 tests passed on the standard Docker bridge. A separate attempt with `--network none` failed four RTPengine client tests that bind the mock daemon to the container's private IPv4 address. The explicit ignored WebSocket component test also passed. Forge audit checked 225 packages against 1,653 bundled advisories with no findings. |

The [browser suite](lab/browser/README.md) verified audio, sustained silence
after mute, restored audio and teardown on both WS and WSS. In the second
combined run, Bob received his INVITE 2,043 ms after Alice received 200 OK.
Extension 2001 reached Bob before forwarding and Carol after the dialplan
flag changed. DND returned 486, the clients completed ACK processing and a
new call succeeded. Both transfers produced REFER and a final NOTIFY with a
200 status fragment. Only the attended call included Replaces. Bob and
Carol exchanged audio in both directions after each transfer. The unknown
destination received 403 with no additional upstream INVITE.

## Remaining roadmap work

These checks cover the tested lab profiles. The browser edge depends on
Asterisk for registration and call features. The UDP registrar and media
relay have separate tests. See the [edge restrictions](docs/adr/browser-websocket.md).
General NAT traversal, presence and topology handling remain outside this
interop evidence. The routing load test does not guarantee concurrent guest
execution. The production migration and hardening gates still require
sanitized reference comparisons, cluster and recovery testing, longer load
tests, security review and release validation. This is not production sign-off.
