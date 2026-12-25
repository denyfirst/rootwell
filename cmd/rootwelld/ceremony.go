package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

type secretReader func(prompt string) (string, error)

// offline runs one of the commands below and gives its exit code. One that
// reads or prints a secret starts only at a terminal.
func offline(args []string, atTerminal bool, read secretReader, out, errs io.Writer) int {
	if handlesSecrets(args) && !atTerminal {
		_, _ = fmt.Fprintln(errs, "this command needs an interactive local terminal; no secret was read or shown")
		return 2
	}
	if err := runOfflineCommand(args, read, out); err != nil {
		_, _ = fmt.Fprintln(errs, err)
		return 1
	}
	return 0
}

// isOfflineCommand names the commands that run with the service stopped.
func isOfflineCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "key-restore", "setup-code", "serving-names", "key-export", "key-rotate", "restore":
		return true
	default:
		return false
	}
}

// handlesSecrets names the offline commands that read or print a secret: they
// run only at an interactive terminal, so nothing lands in a pipe or a log.
// serving-names prints only a public fingerprint, and may run from a script.
// So may restore where the key file is there: it asks for the recovery code
// only without one, and install.sh --back runs it with nothing to type
// (ADR 0122).
func handlesSecrets(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "key-restore", "setup-code", "key-export", "key-rotate":
		return true
	case "restore":
		return len(args) != 4 || !keyFileThere(args[3])
	}
	return false
}

// keyFileThere is what restore goes by: anything at that path, and it reads
// the key there and asks for no code.
func keyFileThere(path string) bool {
	_, err := os.Lstat(path) // #nosec G703 -- a local operator CLI path, never an HTTP input.
	return err == nil
}

// readTerminalSecret never accepts a recovery code through argv, environment,
// a pipe, or a file. The Go string returned to the caller cannot be reliably
// zeroized; callers must keep it short-lived and never log it.
func readTerminalSecret(prompt string) (string, error) {
	if _, err := io.WriteString(os.Stdout, prompt); err != nil {
		return "", errors.New("secret prompt could not be shown")
	}
	raw, err := term.ReadPassword(int(os.Stdin.Fd()))
	_, _ = io.WriteString(os.Stdout, "\n")
	if err != nil {
		return "", errors.New("secret could not be read from the terminal")
	}
	defer clear(raw)
	if len(raw) == 0 || len(raw) > 1024 {
		return "", errors.New("secret length is invalid")
	}
	return string(raw), nil
}
