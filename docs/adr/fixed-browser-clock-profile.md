# Allow the fixed WebRTC bridge with the C# media profile

The access and trunk processes have distinct capabilities. The access
process handles registration and signaling. The trunk process owns
RTPengine control. For the same early offer experiment with all three
SDKs, the latter must support the clock imports of a C# component.

Permit the existing host-only `media_webrtc` section on `csharp-media`
with the existing private IPv4 and fixed upstream checks. The guest
configuration and import list are unchanged. Keep two workers and 16 queue
entries as maxima. Reject edits, group selection, delayed offers, recovery,
reload, registrar, WebSocket and dispatcher settings on this profile.

The host validates SDP and pins the negotiated endpoints. This change
does not authorize general browser ingress, guest I/O or a public media
service. The [configuration tests](../../crates/config/tests/media_webrtc.rs)
exercise both the accepted combination and invalid substitutions.
