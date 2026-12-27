package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOfflineCommandClassificationAndNoSecretArgv(t *testing.T) {
	for _, command := range []string{"key-restore", "setup-code", "serving-names", "key-export", "key-rotate", "restore"} {
		if !isOfflineCommand([]string{command}) {
			t.Fatalf("offline command %q was not classified", command)
		}
	}
	// The access-file ceremonies and the old inventory ceremonies are gone:
	// accounts and certificates live in the vault now.
	for _, command := range []string{"serve", "init", "inventory-init", "inventory-restore", "recovery-enroll", "recovery-rotate", "recovery-reset", "access-snapshot", "access-verify", "access-restore"} {
		if isOfflineCommand([]string{command}) {
			t.Fatalf("%q classified as an offline command", command)
		}
	}
	// Whether the key file is there or not makes a difference to restore alone:
	// without it, restore asks for the recovery code.
	there := filepath.Join(t.TempDir(), "instance.key")
	if err := os.WriteFile(there, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	missing := there + ".gone"
	for command, secret := range map[string][2]bool{
		"key-restore": {true, true}, "setup-code": {true, true}, "key-export": {true, true}, "key-rotate": {true, true},
		"restore": {false, true}, "serving-names": {false, false},
	} {
		for i, key := range []string{there, missing} {
			if handlesSecrets([]string{command, "a", "b", key}) != secret[i] {
				t.Fatalf("%q handles secrets, with the key file %q: %v", command, key, !secret[i])
			}
		}
	}
	for _, args := range [][]string{{"restore"}, {"restore", "a", there}, {"restore", "a", "b", there, there}} {
		if !handlesSecrets(args) {
			t.Fatalf("%q runs without a terminal", args)
		}
	}
	// Without a terminal nothing is read or printed.
	for _, args := range [][]string{{"key-restore", "a", missing}, {"setup-code", "a", there}, {"key-export", "a", there}, {"key-rotate", "a", there}, {"restore", "a", "b", missing}} {
		var out, errs bytes.Buffer
		asked := func(string) (string, error) { t.Errorf("%q asked for a secret", args); return "", errors.New("asked") }
		if code := offline(args, false, asked, &out, &errs); code != 2 || out.Len() != 0 || !strings.Contains(errs.String(), "needs an interactive local terminal") {
			t.Fatalf("%q without a terminal: %d %q %q", args, code, out.String(), errs.String())
		}
	}
	if isOfflineCommand(nil) {
		t.Fatal("no command classified as offline")
	}
}

func TestSetupCodeDisplayFailureDoesNotReturnTheCode(t *testing.T) {
	const code = "secret-setup-code"
	until := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	for _, name := range []string{"", "ada"} {
		err := showSetupCode(failingWriter{}, code, until, name)
		if err == nil || strings.Contains(err.Error(), code) {
			t.Fatalf("display failure leaked the code: %v", err)
		}
		var output bytes.Buffer
		// The code shows once, inside the link, after the #: a code on its own
		// was taken for the recovery code.
		link := "  https://localhost:4180/setup#code=" + code
		if name != "" {
			link += "&name=" + name
		}
		if err := showSetupCode(&output, code, until, name); err != nil || strings.Count(output.String(), code) != 1 ||
			!strings.HasSuffix(output.String(), "\n\n"+link+"\n") || !strings.Contains(output.String(), "2026-11-25 12:00") {
			t.Fatalf("successful display did not end with the link, with the code in it alone, and say its end: %v %q", err, output.String())
		}
		text := strings.Join(strings.Fields(output.String()), " ")
		if name != "" && !strings.Contains(text, "a new password for "+name) {
			t.Fatal("a reset code does not say which account it replaces")
		}
		for _, said := range []string{"The link below holds the setup code: there is nothing to type", "at another address, put that in place of localhost:4180", "Open it in your browser once Rootwell runs, and choose a"} {
			if !strings.Contains(text, said) {
				t.Fatalf("the link does not come with %q: %q", said, text)
			}
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("simulated terminal failure") }

// One wrong key does not end an install: the question comes again, until the
// person types SAVED, in capitals or not, or gives no answer any more. It says
// what was wrong: another word, or the code itself.
func TestSavedIsAskedForUntilItIsTyped(t *testing.T) {
	const first, word, itself = "Written down? Type SAVED", "That was not SAVED", "That is the code itself"
	type step struct {
		answer string
		err    error
		next   string // how the question after it begins; "" when none comes
	}
	gone := errors.New("the terminal is gone")
	for name, c := range map[string]struct {
		steps []step
		saved bool
	}{
		"at once":              {[]step{{"SAVED", nil, ""}}, true},
		"in small letters":     {[]step{{"saved\n", nil, ""}}, true},
		"with spaces":          {[]step{{"  Saved \r\n", nil, ""}}, true},
		"after Enter alone":    {[]step{{"\n", nil, word}, {"", errNothingTyped, word}, {"saved", nil, ""}}, true},
		"after the code":       {[]step{{"rw1-abcde", nil, itself}, {"RW1-ABCDE-FGHIJ", nil, itself}, {"SAVED", nil, ""}}, true},
		"after other words":    {[]step{{"yes", nil, word}, {"not saved", nil, word}, {"saved.", nil, word}, {"SAVE", nil, word}, {"SAVEDSAVED", nil, word}, {"SAVED", nil, ""}}, true},
		"never":                {[]step{{"no", nil, word}, {"", gone, ""}}, false},
		"with no terminal":     {[]step{{"", gone, ""}}, false},
		"cut off at the word":  {[]step{{"SAVED", gone, ""}}, false},
		"cut off after a line": {[]step{{"no", nil, word}, {"SAVED", gone, ""}}, false},
	} {
		asked, want := 0, first
		saved := confirmSaved(func(prompt string) (string, error) {
			if want == "" || !strings.HasPrefix(prompt, want) || !strings.Contains(prompt, "SAVED") {
				t.Fatalf("%s: question %d is %q, want %q", name, asked+1, prompt, want)
			}
			s := c.steps[asked]
			asked, want = asked+1, s.next
			return s.answer, s.err
		})
		if saved != c.saved || asked != len(c.steps) {
			t.Fatalf("%s: %v after %d answers", name, saved, asked)
		}
	}
}
