# Example design fixtures

- `server.toml`: data-only host settings and application snapshot; all targets are fictional private lab service names.
- `manifest.toml`: requested permissions and state version; the operator must grant permissions separately.
- `config.schema.json`: validates the `[application]` subtree. URI semantic checks belong to host/guest initialization; regex alone is not validation.
- `compose.lab.yml`: **non-runnable blueprint** until future implementation supplies images, compiled router packages, `asterisk/` and `scenarios/` fixtures, readiness probes, and pinned image variables. No Docker or SIP tests were run here. Do not replace missing files with empty stubs. Chapter 08 specifies the test behavior and acceptance cases.
- `../wit/router.wit`: draft interface to prove in phase 0; includes initial HTTP continuation shape but broader registrar, dialog and branch APIs are specified in prose for later design. This is intentionally not a complete ABI and has not been compiled. Use real toolchain validation before freezing it.

All example values are invented, not copied from production. Native Go/Rust SDK calls in chapter 02 are illustrative. No compiled component is provided.
