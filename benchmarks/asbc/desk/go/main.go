package main

import (
	"go.bytecodealliance.org/cm"
	"ksip.dev/router-go/gen/ksip/routing/types"
)

func route(method, uri string) types.Decision {
	var suffix string
	switch method {
	case "SUBSCRIBE":
		suffix = "@events.invalid"
	case "INVITE":
		suffix = "@location.invalid"
	}
	if suffix != "" {
		switch uri {
		case "sip:alice@sip.lab.invalid":
			return types.DecisionRelay(types.Target{URI: "sip:alice" + suffix})
		case "sip:bob@sip.lab.invalid":
			return types.DecisionRelay(types.Target{URI: "sip:bob" + suffix})
		}
	}
	return types.DecisionRespond(types.Reply{Status: 403, Reason: cm.Some("Forbidden")})
}

func main() {}
