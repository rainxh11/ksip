//go:build ksip_test

package main

import (
	"go.bytecodealliance.org/cm"
	"ksip.dev/router-go/gen/ksip/routing/types"
	"ksip.dev/router-go/sip"
)

// These deliberately unsafe decisions and unbounded execution are solely for
// exercising the host's validation and execution budgets in isolated tests.
func fixtureRoute(c context, method string) (sip.Reply, bool, error) {
	accepted := sip.Reply{Status: 202, Reason: "Accepted"}
	forbidden := sip.Reply{Status: 403, Reason: "Forbidden"}
	switch method {
	case "TRAP":
		panic("deliberate test trap")
	case "LOOP":
		for {
		}
	case "INVALID":
		return sip.Reply{Status: 700, Reason: "Invalid"}, true, nil
	case "INJECT":
		return sip.Reply{Status: 400, Reason: "Bad\r\nInjected: yes"}, true, nil
	case "DENY":
		return forbidden, true, nil
	case "ECHO":
		r := c.handle.Headers("X-Ksip-Test")
		if e := r.Err(); e != nil {
			return sip.Reply{}, true, hostError{*e}
		}
		for _, header := range r.OK().Slice() {
			if string(header.Value.Slice()) == "yes" {
				return accepted, true, nil
			}
		}
		return forbidden, true, nil
	case "STAGE":
		r := c.handle.AppendHeader(types.Header{Name: "X-Ksip-Stage", Value: cm.ToList([]byte("yes"))})
		if e := r.Err(); e != nil {
			return sip.Reply{}, true, hostError{*e}
		}
		h := c.handle.Headers("X-Ksip-Stage")
		if e := h.Err(); e != nil {
			return sip.Reply{}, true, hostError{*e}
		}
		for _, header := range h.OK().Slice() {
			if string(header.Value.Slice()) == "yes" {
				return accepted, true, nil
			}
		}
		return forbidden, true, nil
	case "PROTECTED":
		r := c.handle.AppendHeader(types.Header{Name: "Via", Value: cm.ToList([]byte("test"))})
		if e := r.Err(); e != nil {
			if e.Code == types.ErrorCodeUnauthorized {
				return forbidden, true, nil
			}
			return sip.Reply{}, true, hostError{*e}
		}
		return sip.Reply{Status: 500, Reason: "Protection Failed"}, true, nil
	default:
		return sip.Reply{}, false, nil
	}
}
