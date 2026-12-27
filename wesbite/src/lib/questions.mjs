// These pairs supply the visible guide sections, Markdown and FAQPage markup.
export const questions = {
  '/docs/': [
    ['What does KSIP do?', 'KSIP registers SIP endpoints and routes signaling between clients and destinations such as a PBX. Its Rust host manages transactions, timers and registration lifetimes. A WebAssembly policy proposes how to handle each request.'],
    ['Which languages can I use for a routing policy?', 'The project generator supports Rust, Go, C#, TypeScript and Dart. Rust is the reference SDK. Go uses TinyGo, and the C#, TypeScript and Dart profiles are experimental. Check the SDK maturity table before choosing a profile.'],
    ['Does KSIP carry the audio for a call?', 'KSIP handles SIP signaling. Media can flow directly between endpoints or through a separate relay such as RTPengine. Audio packets stay outside the WebAssembly component.'],
  ],
  '/docs/writing-a-policy/': [
    ['Where do I edit the Rust starter?', 'Edit the route function in my-router/src/lib.rs. Test the method and request URI you want to allow, along with a similar URI that the policy must reject.'],
    ['Which file do I load into KSIP?', 'The project build exports my-router/out/policy.wasm. The local example mounts that file as /lab/router.wasm alongside /lab/server.toml. The component filename must match the configuration.'],
  ],
  '/docs/routing-api/': [
    ['What defines the KSIP component interface?', 'The file wit/router.wit defines the router world in the ksip:routing@0.1.0 package. It specifies the types and functions shared by the host and the WebAssembly component.'],
    ['Can the host reject a valid relay decision?', 'Yes. The host checks permissions, the destination and the current transaction before sending. A CANCEL received while the policy runs can invalidate the proposed relay.'],
  ],
  '/docs/built-in-services/': [
    ['How can a policy look up a customer in PostgreSQL?', 'Configure a managed PostgreSQL statement and grant the policy access to it. The policy passes arguments to the named statement. The host binds the values and uses its connection pool.'],
    ['Who supplies the credential for a billing request?', 'In the authenticated REST example, the host supplies the bearer credential for the configured billing service. The policy selects the permitted operation and path.'],
  ],
  '/docs/equivalent-syntax/': [
    ['How do I read the SIP method and request URI?', 'The Rust, Go and C# starters receive the method and request URI as routing function arguments. Compare those values directly in your language.'],
    ['Can I copy a Kamailio route into a TOML file?', 'No. TOML holds configuration data. Express the routing decisions in a policy and compile it into a WebAssembly component.'],
  ],
  '/docs/kamailio-comparison/': [
    ['How do I compare a ported dial plan with the original?', 'Run the same inputs through both implementations. Compare the final SIP response, which PBX received each request and whether denied requests reached an upstream.'],
  ],
  '/docs/module-map/': [
    ['Does KSIP load Kamailio modules?', 'No. KSIP uses native host capabilities and compiled routing policies. Use the map to identify which behavior belongs in the host, in the policy or in a separate service.'],
  ],
  '/docs/config/': [
    ['Where does the server look for a routing component?', 'The component filename is relative to the directory containing the TOML configuration. The local example places server.toml and router.wasm in the same read-only directory.'],
  ],
  '/docs/lab/lifecycle/': [
    ['What happens to an existing call during a policy reload?', 'In the signed reload lab, a new INVITE receives a 403 under the new policy. A retransmission of the original INVITE retains its 200 response, and the existing dialog completes its ACK and BYE exchange.'],
  ],
  '/docs/tools/ksip-routing/': [
    ['Can the generator write into an existing project?', 'No. Choose a new destination under an existing parent directory. The generator rejects existing destinations and symlink parents.'],
  ],
  '/docs/sdks/rust/': [
    ['What do native Rust policy tests cover?', 'Native tests check routing decisions through a mockable request interface. To verify the component interface, build the WebAssembly artifact and run it in Wasmtime with the expected host imports.'],
  ],
  '/docs/sdks/go/': [
    ['Which Go component exercises proxy routing?', 'Build with the ksip_proxy tag to produce go-proxy.wasm. The proxy lab covers routing to Asterisk, serial failover, parallel branches and an authorized redirect.'],
  ],
  '/docs/sdks/csharp/': [
    ['Which C# host profile supports stateful UDP routing?', 'Use the experimental csharp-proxy profile. The default strict linker rejects the clock imports that the C# runtime requires.'],
  ],
  '/docs/sdks/typescript/': [
    ['What should I deploy after compiling the TypeScript example?', 'Build the loadable component and use artifacts/typescript/policy.wasm with the strict host. The JavaScript file is an intermediate build output. Keep the QuickJS license with the component.'],
  ],
  '/docs/sdks/dart/': [
    ['Where do I change routing behavior in the Dart SDK?', 'Edit the synchronous route function in example/policy.dart and update the tests. The entry point in example/main.dart registers the function for the guest adapter.'],
  ],
  '/docs/benchmarks/': [
    ['What does the routing comparison measure?', 'The lab sends the same SIPp traffic through Kamailio and three KSIP components. It compares call outcomes and memory use. Separate capacity runs measure sustained throughput.'],
  ],
};
