package policy

import "testing"

func TestRoute(t *testing.T) {
	cases := []struct {
		method, uri string
		status      uint16
		target      string
		drop        bool
	}{
		{"OPTIONS", "x", 200, "", false}, {"INVITE", "sip:100@sip.lab.invalid", 0, "sip:100@asterisk-a.invalid", false},
		{"ACK", "x", 0, "", true}, {"CANCEL", "x", 0, "", true},
		{"INVITE", "sip:101@sip.lab.invalid", 405, "", false}, {"INVITE", "sip:100@sip.lab.invalid.evil", 405, "", false}, {"BYE", "x", 405, "", false},
	}
	for _, c := range cases {
		got := Route(c.method, c.uri)
		if got.Reply.Status != c.status || got.Target != c.target || got.Drop != c.drop {
			t.Errorf("%s %s: %+v", c.method, c.uri, got)
		}
		if c.status == 405 && got.Reply.Reason != "Method Not Allowed" {
			t.Errorf("reason: %q", got.Reply.Reason)
		}
	}
}
