//go:build !ksip_test

package main

import "ksip.dev/router-go/sip"

func fixtureRoute(_ context, _ string) (sip.Reply, bool, error) {
	return sip.Reply{}, false, nil
}
