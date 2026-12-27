//go:build tinygo.wasm && wasm_unknown

package main

import (
	"go.bytecodealliance.org/cm"
	latefork "ksip.dev/router-go/gen/ksip/deferred/late-fork"
	livefork "ksip.dev/router-go/gen/ksip/deferred/live-fork"
	policy "ksip.dev/router-go/gen/ksip/deferred/policy"
	"ksip.dev/router-go/gen/ksip/routing/combined"
	"ksip.dev/router-go/gen/ksip/routing/host"
	"ksip.dev/router-go/gen/ksip/routing/router"
	"ksip.dev/router-go/gen/ksip/routing/types"
)

func init() {
	combined.Exports.Initialize = func(c router.Initialization) (r cm.Result[router.HostError, struct{}, router.HostError]) {
		generation = c.Generation
		schema = c.StateSchema
		r.SetOK(struct{}{})
		return
	}
	combined.Exports.OnRequest = func(rep cm.Rep) (r cm.Result[combined.DecisionShape, router.Decision, router.HostError]) {
		c := host.Context(rep)
		defer c.ResourceDrop()
		m := c.RequestMetadata()
		if e := m.Err(); e != nil {
			r.SetErr(*e)
			return
		}
		if !allowed(*m.OK()) {
			r.SetOK(types.DecisionDrop())
			return
		}
		body := c.Body()
		if e := body.Err(); e != nil {
			r.SetErr(*e)
			return
		}
		if body.OK().Len() != 0 {
			r.SetOK(types.DecisionDrop())
			return
		}
		for _, name := range []string{"X-Authorization-JWT", "Contact"} {
			h := c.Headers(name)
			if e := h.Err(); e != nil {
				r.SetErr(*e)
				return
			}
			if h.OK().Len() != 0 {
				r.SetOK(types.DecisionDrop())
				return
			}
		}
		meta := m.OK()
		target := "sip:127.0.0.1:5090"
		if (meta.Listener == "pbx-inbound" || meta.Listener == "pbx-offline") && meta.Revision != ^uint64(0) {
			target = meta.RequestURI
		}
		r.SetOK(types.DecisionRelay(types.Target{URI: target}))
		return
	}
	combined.Exports.OnEvent = func(rep cm.Rep, _ router.Event) (r cm.Result[combined.DecisionShape, router.Decision, router.HostError]) {
		defer host.Context(rep).ResourceDrop()
		r.SetOK(types.DecisionDrop())
		return
	}
	policy.Exports.Admit = admit
	policy.Exports.Resume = resume
	latefork.Exports.Authorize = func(a policy.RegistrationEvent) policy.Resolution {
		if a.Cause != policy.TriggerRegistration {
			return policy.ResolutionDeny
		}
		return resume(a)
	}
	livefork.Exports.Authorize = func(a policy.Admission) policy.Resolution {
		if generation == 0 || generation != a.Generation || a.Revision == 0 || a.RegistrationRevision == 0 || !mobileURI(a.RequestURI) {
			return policy.ResolutionDeny
		}
		return policy.ResolutionAppend
	}
}
func main() {}
