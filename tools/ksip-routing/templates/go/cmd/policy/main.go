package main

import (
	"go.bytecodealliance.org/cm"
	"ksip.dev/router-go/gen/ksip/routing/host"
	"ksip.dev/router-go/gen/ksip/routing/router"
	"ksip.dev/router-go/gen/ksip/routing/types"
	"ksip.dev/router-go/policy"
)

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
		metadata := host.Context(ctx).RequestMetadata()
		if e := metadata.Err(); e != nil {
			r.SetErr(*e)
			return
		}
		d := policy.Route(metadata.OK().Method, metadata.OK().RequestURI)
		if d.Drop {
			r.SetOK(types.DecisionDrop())
		} else if d.Target != "" {
			r.SetOK(types.DecisionRelay(types.Target{URI: d.Target}))
		} else {
			r.SetOK(types.DecisionRespond(types.Reply{Status: d.Reply.Status, Reason: cm.Some(d.Reply.Reason)}))
		}
		return
	}
	router.Exports.OnEvent = func(ctx cm.Rep, _ router.Event) (r cm.Result[router.DecisionShape, router.Decision, router.HostError]) {
		defer host.Context(ctx).ResourceDrop()
		r.SetErr(types.HostError{Code: types.ErrorCodeUnsupported, Detail: "event handling not implemented"})
		return
	}
}
func main() {}
