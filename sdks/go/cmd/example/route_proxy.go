//go:build ksip_proxy && !ksip_test

package main

import (
	"go.bytecodealliance.org/cm"
	"ksip.dev/router-go/gen/ksip/routing/types"
	"ksip.dev/router-go/sip"
)

func routeRequest(c context) (types.Decision, error) {
	metadata := c.handle.RequestMetadata()
	if e := metadata.Err(); e != nil {
		return types.Decision{}, hostError{*e}
	}
	decision := sip.RouteProxyLab(metadata.OK().Method, metadata.OK().RequestURI)
	if decision.Target != "" {
		return types.DecisionRelay(types.Target{URI: decision.Target}), nil
	}
	return types.DecisionRespond(types.Reply{Status: decision.Reply.Status, Reason: cm.Some(decision.Reply.Reason)}), nil
}
