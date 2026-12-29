package main

import (
	"testing"

	"github.com/denyfirst/rootwell"
)

// rootwelld says which release it is, and only when asked exactly that: a
// version request never reaches a command that reads the vault or a secret.
func TestRootwelldSaysWhichReleaseItIs(t *testing.T) {
	for _, args := range [][]string{{"--version"}, {"version"}} {
		said, ok := aboutItself(args)
		if !ok || said != "rootwelld development\n" {
			t.Errorf("%v answered %q, %v", args, said, ok)
		}
	}
	for _, args := range [][]string{nil, {}, {"--version", "x"}, {"-version"}, {"licences", "x"}, {"licence"}, {"serve"}, {"init", "/data", "/key/instance.key"}} {
		if said, ok := aboutItself(args); ok {
			t.Errorf("%v was answered as a question about the program: %q", args, said)
		}
	}
}

func TestRootwelldPrintsTheLicences(t *testing.T) {
	for _, args := range [][]string{{"--licences"}, {"licences"}} {
		if said, ok := aboutItself(args); !ok || said != rootwell.Licences("development") {
			t.Errorf("%v answered %.80q, %v", args, said, ok)
		}
	}
}
