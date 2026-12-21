package sip

import (
	"errors"
	"testing"
)

type mockContext struct {
	method string
	err    error
}

func (c mockContext) Method() (string, error) { return c.method, c.err }

func TestRoute(t *testing.T) {
	for _, tt := range []struct {
		method string
		want   Reply
	}{
		{"OPTIONS", Reply{200, "OK"}},
		{"INVITE", Reply{405, "Method Not Allowed"}},
		{"", Reply{405, "Method Not Allowed"}},
	} {
		got, err := Route(mockContext{method: tt.method})
		if err != nil || got != tt.want {
			t.Fatalf("%q: got %#v, %v; want %#v", tt.method, got, err, tt.want)
		}
	}
}

func TestRoutePropagatesHostError(t *testing.T) {
	want := errors.New("host rejected access")
	_, err := Route(mockContext{err: want})
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}
