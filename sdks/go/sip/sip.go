// Package sip provides the small, native-testable policy surface used by the
// initial routing guest. It does not perform network or protocol operations.
package sip

const (
	Options          = "OPTIONS"
	OK               = 200
	MethodNotAllowed = 405
)

// Context is valid only for the duration of the current guest invocation.
type Context interface {
	Method() (string, error)
}

// Reply describes a staged response; the host validates and sends it.
type Reply struct {
	Status uint16
	Reason string
}

// Route is an example policy written with ordinary Go control flow.
func Route(ctx Context) (Reply, error) {
	method, err := ctx.Method()
	if err != nil {
		return Reply{}, err
	}
	switch method {
	case Options:
		return Reply{Status: OK, Reason: "OK"}, nil
	default:
		return Reply{Status: MethodNotAllowed, Reason: "Method Not Allowed"}, nil
	}
}
