// Package policy contains the editable, side-effect-free routing policy.
package policy

import "ksip.dev/router-go/sip"

type Decision struct {
	Reply  sip.Reply
	Target string
	Drop   bool
}

func Route(method, uri string) Decision {
	switch method {
	case "OPTIONS":
		return Decision{Reply: sip.Reply{Status: sip.OK, Reason: "OK"}}
	case "ACK", "CANCEL":
		return Decision{Drop: true}
	case "INVITE":
		// Relay only this exact synthetic lab destination.
		if uri == "sip:100@sip.lab.invalid" {
			return Decision{Target: "sip:100@asterisk-a.invalid"}
		}
	}
	return Decision{Reply: sip.Reply{Status: sip.MethodNotAllowed, Reason: "Method Not Allowed"}}
}
