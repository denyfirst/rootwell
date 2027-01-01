// Command rootwell-deliver puts certificates from Rootwell in their place on the server
// Rootwell runs on (ADR 0136). It runs there as root, beside Rootwell's container:
// once by hand for each website, and then by systemd whenever Rootwell has a newer
// certificate.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/denyfirst/rootwell"
	"github.com/denyfirst/rootwell/internal/onserver"
	"github.com/denyfirst/rootwell/internal/version"
)

const usage = `Rootwell puts certificates in their place on this server.

  sudo /usr/local/sbin/rootwell-deliver add           choose a certificate that Rootwell keeps up to date
  sudo /usr/local/sbin/rootwell-deliver list          show what it keeps up to date
  sudo /usr/local/sbin/rootwell-deliver remove NAME   stop that for one of them; its files stay
  sudo /usr/local/sbin/rootwell-deliver repair        have systemd listen for Rootwell again

  rootwell-deliver --version
  rootwell-deliver --licences

systemd starts "serve" when Rootwell has a certificate, and "finish" when the server
starts.
`

func main() {
	os.Exit(run(until(os.Args[1:]), onserver.New(), os.Geteuid(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// until is how long a command may take: until it is told to end, so that nothing stays
// half done. "add" waits for a person, who ends it at any question.
func until(args []string) context.Context {
	if slices.Contains(args, "add") {
		return context.Background()
	}
	ctx, _ := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	return ctx
}

func run(ctx context.Context, s *onserver.Server, user int, args []string, in *os.File, out, problems io.Writer) int {
	var do func() error
	switch {
	case len(args) == 1 && args[0] == "add":
		do = func() error { return s.Add(ctx, in, out) }
	case len(args) == 1 && args[0] == "list":
		do = func() error { return s.List(ctx, out) }
	case len(args) == 1 && args[0] == "repair":
		do = func() error { return s.Repair(ctx, out) }
	case len(args) == 2 && args[0] == "remove":
		do = func() error { return s.Remove(ctx, args[1], out) }
	case len(args) == 1 && args[0] == "serve":
		do = func() error { return s.Serve(ctx, in) }
	case len(args) == 1 && args[0] == "finish":
		do = s.Finish
	case len(args) == 1 && args[0] == "--version":
		return written(fmt.Fprintf(out, "rootwell-deliver %s\n", version.Value()))
	case len(args) == 1 && args[0] == "--licences":
		return written(io.WriteString(out, rootwell.Licences(version.Value())))
	case len(args) == 1 && (args[0] == "--help" || args[0] == "-h"):
		return written(io.WriteString(out, usage))
	default:
		_, _ = io.WriteString(problems, usage)
		return 2
	}
	if user != 0 {
		_, _ = io.WriteString(problems, "rootwell-deliver: only root can do this; put sudo before it\n")
		return 1
	}
	if err := do(); err != nil {
		_, _ = fmt.Fprintf(problems, "rootwell-deliver: %v\n", err)
		return 1
	}
	return 0
}

func written(_ int, err error) int {
	if err != nil {
		return 1
	}
	return 0
}
