package main

import (
	"bytes"
	"encoding/binary"
	"strings"

	"go.bytecodealliance.org/cm"
	policy "ksip.dev/router-go/gen/ksip/deferred/policy"
	"ksip.dev/router-go/gen/ksip/routing/types"
)

var generation uint64
var schema uint32

func validUser(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.ContainsRune("-_.+", rune(b))) {
			return false
		}
	}
	return true
}
func inviteURI(s string) bool {
	return strings.HasPrefix(s, "sip:") && strings.HasSuffix(s, "@local.sip") && validUser(strings.TrimSuffix(strings.TrimPrefix(s, "sip:"), "@local.sip"))
}
func mobileURI(s string) bool {
	if !strings.HasPrefix(s, "sip:m-") || !strings.HasSuffix(s, "@local.sip") {
		return false
	}
	user := strings.TrimSuffix(strings.TrimPrefix(s, "sip:m-"), "@local.sip")
	i := strings.LastIndexByte(user, '.')
	return i > 0 && i < len(user)-1 && validUser(user)
}
func allowed(m types.Metadata) bool {
	inbound := m.Listener == "pbx-inbound" || m.Listener == "pbx-offline"
	subscribe := m.Method == "SUBSCRIBE" && m.Listener == "" && (m.RequestURI == "sip:100@local.sip" || m.RequestURI == "sip:m-alice@local.sip" || m.RequestURI == "sip:m-alice.blue@local.sip")
	request := m.Method == "REGISTER" && m.RequestURI == "sip:local.sip" || m.Method == "INVITE" && inviteURI(m.RequestURI) || subscribe
	offline := m.Listener != "pbx-offline" || strings.HasPrefix(m.RequestURI, "sip:m-") && strings.HasSuffix(m.RequestURI, "@local.sip") && strings.Contains(strings.TrimSuffix(strings.TrimPrefix(m.RequestURI, "sip:m-"), "@local.sip"), ".")
	return request && offline && m.SourceAddress == "" && (m.Listener == "" || inbound && m.Method == "INVITE") && (!inbound || m.Protocol == types.TransportUDP) && (m.Listener != "" || m.Protocol == types.TransportWs) && m.TransactionID.None()
}
func state(g, r, b uint64, uri string) []byte {
	if len(uri) > 227 {
		return nil
	}
	v := make([]byte, 29+len(uri))
	copy(v, []byte{'K', 'S', 'I', 'P', 1})
	binary.LittleEndian.PutUint64(v[5:13], g)
	binary.LittleEndian.PutUint64(v[13:21], r)
	binary.LittleEndian.PutUint64(v[21:29], b)
	copy(v[29:], uri)
	return v
}
func admit(a policy.Admission) cm.Option[policy.Continuation] {
	if generation == 0 || generation != a.Generation || a.Revision == 0 || !mobileURI(a.RequestURI) {
		return cm.None[policy.Continuation]()
	}
	s := state(generation, a.Revision, a.RegistrationRevision, a.RequestURI)
	if s == nil {
		return cm.None[policy.Continuation]()
	}
	return cm.Some(policy.Continuation{Schema: schema, State: cm.ToList(s)})
}
func resume(a policy.RegistrationEvent) policy.Resolution {
	s := a.Saved.State.Slice()
	if generation == 0 || generation != a.Generation || a.Revision == 0 || a.RemainingMs < 1 || a.RemainingMs > 30000 || a.Saved.Schema != schema || !mobileURI(a.RequestURI) || len(s) < 29 || len(s) > 256 {
		return policy.ResolutionDeny
	}
	r := binary.LittleEndian.Uint64(s[13:21])
	b := binary.LittleEndian.Uint64(s[21:29])
	if r == 0 || a.Revision < r || a.RegistrationRevision <= b || !bytes.Equal(state(generation, r, b, a.RequestURI), s) {
		return policy.ResolutionDeny
	}
	return policy.ResolutionAppend
}
