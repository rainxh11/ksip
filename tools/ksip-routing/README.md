# ksip-routing

Generate a standalone KSIP router with Node.js 20+ and build it in Linux/amd64 Docker with BuildKit. From a KSIP checkout containing the local package, run

```sh
npx --yes --package=./artifacts/ksip-routing/ksip-routing-0.1.0.tgz ksip-routing --sdk csharp my-router
cd my-router
docker build --output type=local,dest=out .
```

If the package is installed in your project, use `npx ksip-routing --sdk csharp`. The command also accepts `rust`, `go`, `typescript` and `dart`, with aliases `cs`, `golang` and `ts`. Run `--list`, `--help` or `--version` for details.

The default destination is `ksip-routing-<sdk>`. You can pass a relative destination or use `--out projects/my-router`. Use a trusted working directory with no concurrent changes. Parent directories must already exist. The CLI rejects symlink parents, traversal and existing destinations.

The launcher runs the bundled Rust generator using Node's experimental WASI API. It preopens the working directory and passes an empty environment. All five projects include SDK source, WIT, example policy, tests and Docker build files. The first build needs network access for toolchains and dependencies. Edit the example and its tests together. The output is `out/policy.wasm`. Read the generated README for KSIP host profile requirements and limits. Generation and builds leave your server configuration unchanged.
