//go:build !ksip_proxy

package main

import (
	"go.bytecodealliance.org/cm"
	"ksip.dev/router-go/gen/ksip/routing/types"
	"ksip.dev/router-go/sip"
)

func routeRequest(c context) (types.Decision, error) {
	method, err := c.Method()
	if err != nil {
		return types.Decision{}, err
	}
	reply, handled, err := fixtureRoute(c, method)
	if !handled && err == nil {
		reply, err = sip.Route(methodContext(method))
	}
	if err != nil {
		return types.Decision{}, err
	}
	return types.DecisionRespond(types.Reply{Status: reply.Status, Reason: cm.Some(reply.Reason)}), nil
}
