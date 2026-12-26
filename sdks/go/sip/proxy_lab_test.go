//go:build ksip_proxy

package sip

import "testing"

func TestProxyLabExactRoutes(t *testing.T) {
	for _, tt := range []struct{ uri, target string }{
		{"sip:100@sip.lab.invalid", "sip:100@asterisk-a.invalid"},
		{"sip:101@sip.lab.invalid", "sip:101@asterisk-a.invalid"},
		{"sip:102@sip.lab.invalid", "sip:102@asterisk-a.invalid"},
		{"sip:110@sip.lab.invalid", "sip:110@serial.invalid"},
		{"sip:111@sip.lab.invalid", "sip:111@parallel.invalid"},
		{"sip:112@sip.lab.invalid", "sip:112@redirect.invalid"},
	} {
		if got, want := RouteProxyLab("INVITE", tt.uri), (ProxyDecision{Target: tt.target}); got != want {
			t.Errorf("%q: got %#v, want %#v", tt.uri, got, want)
		}
	}
}

func TestProxyLabDeniesUnknownRequests(t *testing.T) {
	for _, tt := range []struct{ method, uri string }{
		{"INVITE", "sip:100@other.invalid"},
		{"INVITE", "sip:103@sip.lab.invalid"},
		{"INVITE", "sip:110@other.invalid"},
		{"INVITE", "sip:111@sip.lab.invalid;transport=udp"},
		{"INVITE", "sip:112@sip.lab.invalid;transport=udp"},
		{"INVITE", "sip:112@other.invalid"},
		{"BYE", "sip:112@sip.lab.invalid"},
		{"BYE", "sip:110@sip.lab.invalid"},
		{"BYE", "sip:100@sip.lab.invalid"},
		{"invite", "sip:100@sip.lab.invalid"},
		{"INVITE", "sip:100@sip.lab.invalid;transport=udp"},
		{"INVITE", "sip:100@sip.lab.invalid\r\nX: bad"},
		{"TRAP", "sip:100@sip.lab.invalid"},
		{"", ""},
	} {
		if got, want := RouteProxyLab(tt.method, tt.uri), (ProxyDecision{Reply: Reply{403, "Forbidden"}}); got != want {
			t.Errorf("%q %q: got %#v, want %#v", tt.method, tt.uri, got, want)
		}
	}
}

func TestProxyLabOptions(t *testing.T) {
	for _, uri := range []string{"sip:health@sip.lab.invalid", "sip:100@other.invalid", ""} {
		if got, want := RouteProxyLab("OPTIONS", uri), (ProxyDecision{Reply: Reply{200, "OK"}}); got != want {
			t.Errorf("%q: got %#v, want %#v", uri, got, want)
		}
	}
}
