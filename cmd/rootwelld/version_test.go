package main

import "testing"

// rootwelld says which release it is, and only when asked exactly that: a
// version request never reaches a command that reads the vault or a secret.
func TestRootwelldSaysWhichReleaseItIs(t *testing.T) {
	for _, args := range [][]string{{"--version"}, {"version"}} {
		line, ok := versionLine(args)
		if !ok || line != "rootwelld development\n" {
			t.Errorf("%v answered %q, %v", args, line, ok)
		}
	}
	for _, args := range [][]string{nil, {}, {"--version", "x"}, {"-version"}, {"serve"}, {"init", "/data", "/key/instance.key"}} {
		if line, ok := versionLine(args); ok {
			t.Errorf("%v was answered as a version request: %q", args, line)
		}
	}
}
