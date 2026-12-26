//go:build ksip_proxy

package sip

// ProxyDecision is a lab-only staged relay or reply, validated by the host.
type ProxyDecision struct {
	Target string
	Reply  Reply
}

// RouteProxyLab matches the Rust proxy-lab policy using exact request values.
func RouteProxyLab(method, uri string) ProxyDecision {
	if method == "OPTIONS" {
		return ProxyDecision{Reply: Reply{Status: 200, Reason: "OK"}}
	}
	if method == "INVITE" {
		var target string
		switch uri {
		case "sip:100@sip.lab.invalid":
			target = "sip:100@asterisk-a.invalid"
		case "sip:101@sip.lab.invalid":
			target = "sip:101@asterisk-a.invalid"
		case "sip:102@sip.lab.invalid":
			target = "sip:102@asterisk-a.invalid"
		case "sip:110@sip.lab.invalid":
			target = "sip:110@serial.invalid"
		case "sip:111@sip.lab.invalid":
			target = "sip:111@parallel.invalid"
		case "sip:112@sip.lab.invalid":
			target = "sip:112@redirect.invalid"
		}
		if target != "" {
			return ProxyDecision{Target: target}
		}
	}
	return ProxyDecision{Reply: Reply{Status: 403, Reason: "Forbidden"}}
}
