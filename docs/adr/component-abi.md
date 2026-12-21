# Feasibility ABI revision

Use the router world from the original draft with one pre-release change.
Represent the completion outcome as the named http-outcome variant with
success and failure cases. The payloads remain http-response and host-error.

The original nested anonymous result generated two distinct Go shape types
for the same payload. With wit-bindgen-go v0.7.0 the router package referred
to its own HTTPResponseShape while the completion field required the types
package's HTTPResponseShape. Generated code failed to compile. Using a named
variant let TinyGo compile without patching generated sources. The Rust guest
also rebuilt successfully. This is a change to the draft wire contract and
all bindings must be regenerated together. No previous version was released.

The canonical source is wit/router.wit. Keep ksip-plan/wit/router.wit intact
as a historical design fixture. A successful language build alone does not
prove component instantiation, sandboxing, or behavioral conformance.
