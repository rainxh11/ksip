package main

import "testing"

func TestDeskRoutes(t *testing.T) {
	cases := []struct{ method, uri, target string }{
		{"SUBSCRIBE", "sip:alice@sip.lab.invalid", "sip:alice@events.invalid"},
		{"SUBSCRIBE", "sip:bob@sip.lab.invalid", "sip:bob@events.invalid"},
		{"INVITE", "sip:alice@sip.lab.invalid", "sip:alice@location.invalid"},
		{"INVITE", "sip:bob@sip.lab.invalid", "sip:bob@location.invalid"},
		{"SUBSCRIBE", "sip:carol@sip.lab.invalid", ""},
		{"SUBSCRIBE", "sip:bob@other.invalid", ""},
		{"subscribe", "sip:bob@sip.lab.invalid", ""},
		{"NOTIFY", "sip:bob@sip.lab.invalid", ""},
	}
	for _, tc := range cases {
		d := route(tc.method, tc.uri)
		if tc.target == "" {
			if reply := d.Respond(); reply == nil || reply.Status != 403 {
				t.Errorf("%s %s: expected denial", tc.method, tc.uri)
			}
		} else if target := d.Relay(); target == nil || target.URI != tc.target {
			t.Errorf("%s %s: wrong target", tc.method, tc.uri)
		}
	}
}
