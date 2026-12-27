package main

import (
	"go.bytecodealliance.org/cm"
	policy "ksip.dev/router-go/gen/ksip/deferred/policy"
	"ksip.dev/router-go/gen/ksip/routing/types"
	"testing"
)

func TestRoutes(t *testing.T) {
	good := types.Metadata{Method: "INVITE", RequestURI: "sip:100@local.sip", Protocol: types.TransportWs}
	if !allowed(good) {
		t.Fatal("valid outbound")
	}
	good.SourceAddress = "untrusted"
	if allowed(good) {
		t.Fatal("source accepted")
	}
	good.SourceAddress = ""
	good.TransactionID = cm.Some("id")
	if allowed(good) {
		t.Fatal("transaction accepted")
	}
	good.TransactionID = cm.None[string]()
	good.Method = "SUBSCRIBE"
	if !allowed(good) {
		t.Fatal("subscription rejected")
	}
	good.RequestURI = "sip:other@local.sip"
	if allowed(good) {
		t.Fatal("subscription accepted")
	}
	good.RequestURI = "sip:m-alice.blue@local.sip"
	good.Listener = "pbx-inbound"
	good.Protocol = types.TransportUDP
	if allowed(good) {
		t.Fatal("inbound subscription")
	}
	good.Method = "INVITE"
	good.Listener = "pbx-offline"
	if !allowed(good) {
		t.Fatal("offline mobile")
	}
	good.RequestURI = "sip:m-alice@local.sip"
	if allowed(good) {
		t.Fatal("invalid offline mobile")
	}
}
func TestContinuation(t *testing.T) {
	generation = 9
	schema = 3
	a := policy.Admission{Generation: 9, RequestURI: "sip:m-alice.blue@local.sip", Revision: 5, RegistrationRevision: 10}
	saved := admit(a)
	if saved.None() {
		t.Fatal("admission")
	}
	e := policy.RegistrationEvent{Generation: 9, RequestURI: a.RequestURI, Revision: 5, RegistrationRevision: 11, RemainingMs: 30000, Saved: saved.Value()}
	if resume(e) != policy.ResolutionAppend {
		t.Fatal("resume")
	}
	e.RegistrationRevision = 10
	if resume(e) != policy.ResolutionDeny {
		t.Fatal("stale registration")
	}
	e.RegistrationRevision = 11
	e.Generation = 10
	if resume(e) != policy.ResolutionDeny {
		t.Fatal("generation")
	}
	e.Generation = 9
	e.RemainingMs = 30001
	if resume(e) != policy.ResolutionDeny {
		t.Fatal("deadline")
	}
	e.RemainingMs = 1
	e.Saved.State.Slice()[0] = 0
	if resume(e) != policy.ResolutionDeny {
		t.Fatal("tampered state")
	}
	a.RequestURI = "sip:m-" + string(make([]byte, 230)) + ".x@local.sip"
	if result := admit(a); result.Some() != nil {
		t.Fatal("invalid long uri")
	}
}
