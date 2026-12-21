//go:build ksip_test

package main

func triggerTestTrap(method string) {
	if method == "TRAP" {
		panic("deliberate test trap")
	}
}
