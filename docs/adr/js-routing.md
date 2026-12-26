# TypeScript and Dart routing components

The two experimental SDKs target synchronous request decisions in the existing
`ksip:routing/router@0.1.0` world. Both compilers emit JavaScript. Each
component includes a pinned QuickJS engine, the policy compiled with its
matching bytecode compiler, and guest-side bindings generated from the shared
WIT. KSIP loads one Wasm file. There is no extra engine, plugin, JS process
or language-specific linker in the SIP server.

Running the Dart bootstrap on each request exhausted the strict profile's
fuel. During an offline Docker build Wizer evaluates the top-level script
once, before KSIP supplies generation, schema or request data. Each invocation
starts from that snapshot in a fresh instance with the existing fuel, memory
and deadline limits. Build only trusted source. Keep top-level code deterministic
and distribute the QuickJS license with the component.

The build validates the component and checks the full import list against
the two versioned KSIP interfaces. Guest libc clock reads return zero and
descriptor operations fail locally. The adapter reads metadata and passes
revision and generation as decimal strings. It accepts synchronous replies,
relay proposals, drop and continue-native. Native KSIP retains final
authorization and SIP state. Events drop. Deferred operations, header edits,
configuration access, media, service calls and production routing parity
remain outside this SDK version.

The bundled Rust CLI runs under Node WASI for project generation only.
Its filesystem preopen is unrelated to the server's strictly linked guest.
Use the existing restricted C# proxy profile for the C# starter.
