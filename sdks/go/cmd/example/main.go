// This guest is a feasibility fixture, not a production routing policy.
package main

import (
	"go.bytecodealliance.org/cm"
	"ksip.dev/router-go/gen/ksip/routing/host"
	"ksip.dev/router-go/gen/ksip/routing/router"
	"ksip.dev/router-go/gen/ksip/routing/types"
	"ksip.dev/router-go/sip"
)

type hostError struct{ value types.HostError }

func (e hostError) Error() string { return e.value.Detail }

type context struct{ handle host.Context }

func (c context) Method() (string, error) {
	r := c.handle.RequestMetadata()
	if e := r.Err(); e != nil {
		return "", hostError{*e}
	}
	return r.OK().Method, nil
}

type methodContext string

func (m methodContext) Method() (string, error) { return string(m), nil }

func init() {
	router.Exports.Initialize = func(config router.Initialization) (r cm.Result[router.HostError, struct{}, router.HostError]) {
		if config.StateSchema == 0 {
			r.SetErr(types.HostError{Code: types.ErrorCodeInvalidInput, Detail: "state schema must be nonzero"})
			return
		}
		r.SetOK(struct{}{})
		return
	}
	router.Exports.OnRequest = func(ctx cm.Rep) (r cm.Result[router.DecisionShape, router.Decision, router.HostError]) {
		defer host.Context(ctx).ResourceDrop()
		c := context{host.Context(ctx)}
		method, err := c.Method()
		if err != nil {
			r.SetErr(err.(hostError).value)
			return
		}
		reply, handled, err := fixtureRoute(c, method)
		if !handled && err == nil {
			reply, err = sip.Route(methodContext(method))
		}
		if err != nil {
			r.SetErr(err.(hostError).value)
			return
		}
		r.SetOK(types.DecisionRespond(types.Reply{Status: reply.Status, Reason: cm.Some(reply.Reason)}))
		return
	}
	router.Exports.OnEvent = func(ctx cm.Rep, _ router.Event) (r cm.Result[router.DecisionShape, router.Decision, router.HostError]) {
		defer host.Context(ctx).ResourceDrop()
		r.SetErr(types.HostError{Code: types.ErrorCodeUnsupported, Detail: "event handling not implemented"})
		return
	}
}

func main() {}
