//go:build ksip_proxy && !ksip_test

package main

import (
	"go.bytecodealliance.org/cm"
	"ksip.dev/router-go/gen/ksip/routing/types"
)

// Native ingress and dialog handling are enforced independently by the host.
func routeRequest(c context) (types.Decision, error) {
	metadata := c.handle.RequestMetadata()
	if e := metadata.Err(); e != nil {
		return types.Decision{}, hostError{*e}
	}
	m := metadata.OK()
	if m.Method == "INVITE" && m.RequestURI == "sip:100@sip.lab.invalid" {
		return types.DecisionRelay(types.Target{URI: "sip:100@asterisk-a.invalid"}), nil
	}
	if m.Method == "OPTIONS" && (m.RequestURI == "sip:health@sip.lab.invalid" || m.RequestURI == "sip:health@localhost") {
		return types.DecisionRespond(types.Reply{Status: 200, Reason: cm.Some("OK")}), nil
	}
	return types.DecisionRespond(types.Reply{Status: 403, Reason: cm.Some("Forbidden")}), nil
}
