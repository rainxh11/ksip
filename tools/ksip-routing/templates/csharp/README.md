# C# KSIP routing starter

Edit `Policy/Policy.cs`, then build on a Linux Docker host (x86-64):

```sh
docker build --output type=local,dest=out .
```

The output is `out/policy.wasm`. The build downloads pinned .NET/WASI and Forge tools and locked NuGet packages; allow network access and several gigabytes of build space. It runs the native policy tests before compiling the component. `Sdk`, `wit` and lock files are copied into this project by the CLI, so the generated project needs no repository checkout. Bindings are generated from the included WIT.

Use the experimental KSIP `csharp-proxy` profile with a trusted ingress and an explicitly authorized destination. The default policy responds to OPTIONS, relays only the exact sample INVITE, drops ACK/CANCEL when invoked, and responds 405 to all other requests. Native KSIP owns transaction handling, including protocol-required ACK/CANCEL behavior, and validates relay authorization; this example does not establish an open relay. The profile allows a monotonic clock and restricts host capabilities. See the KSIP C# SDK documentation for its limits. Change the synthetic `.invalid` addresses and configure authorized peers before use.

For native policy tests inside the pinned build environment, build the Docker image normally; the build fails if a test fails. These tests do not establish live SIP interoperability.
