//go:build tinygo.wasm && wasm_unknown

package main

import (
	"go.bytecodealliance.org/cm"
	"ksip.dev/router-go/gen/ksip/routing/host"
	"ksip.dev/router-go/gen/ksip/routing/router"
	"ksip.dev/router-go/gen/ksip/routing/types"
)

func init() {
	router.Exports.Initialize = func(c router.Initialization) (r cm.Result[router.HostError, struct{}, router.HostError]) {
		if c.StateSchema == 0 {
			r.SetErr(types.HostError{Code: types.ErrorCodeInvalidInput, Detail: "state schema must be nonzero"})
		} else {
			r.SetOK(struct{}{})
		}
		return
	}
	router.Exports.OnRequest = func(rep cm.Rep) (r cm.Result[router.DecisionShape, router.Decision, router.HostError]) {
		c := host.Context(rep)
		defer c.ResourceDrop()
		m := c.RequestMetadata()
		if e := m.Err(); e != nil {
			r.SetErr(*e)
			return
		}
		r.SetOK(route(m.OK().Method, m.OK().RequestURI))
		return
	}
	router.Exports.OnEvent = func(rep cm.Rep, _ router.Event) (r cm.Result[router.DecisionShape, router.Decision, router.HostError]) {
		defer host.Context(rep).ResourceDrop()
		r.SetOK(types.DecisionContinueNative())
		return
	}
}
