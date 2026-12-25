package shell

import "testing"

// TestNoChainOfUsers has a program that changes its user back and forth, each time from the last: what was before is let
// go of.
func TestNoChainOfUsers(t *testing.T) {
	login := &Sys{}
	up := login
	for range 5 {
		up = &Sys{parent: up.first()}
	}
	if up.parent != login {
		t.Error("a program keeps every user it has been")
	}
}
