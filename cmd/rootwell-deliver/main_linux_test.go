package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/onserver"
)

// broken is an output that is full.
type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, errors.New("full") }

func TestWhatAPersonTypes(t *testing.T) {
	nothing, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer nothing.Close()
	for name, c := range map[string]struct {
		args     []string
		status   int
		out, bad string // what each begins with
	}{
		"nothing":              {nil, 2, "", "Rootwell puts certificates"},
		"a word of no command": {[]string{"install"}, 2, "", "Rootwell puts certificates"},
		"add with a name":      {[]string{"add", "shop.example.com"}, 2, "", "Rootwell puts certificates"},
		"remove nothing":       {[]string{"remove"}, 2, "", "Rootwell puts certificates"},
		"serve with a name":    {[]string{"serve", "x"}, 2, "", "Rootwell puts certificates"},
		"repair with a name":   {[]string{"repair", "shop.example.com"}, 2, "", "Rootwell puts certificates"},
		"help":                 {[]string{"--help"}, 0, "Rootwell puts certificates", ""},
		"short help":           {[]string{"-h"}, 0, "Rootwell puts certificates", ""},
		"its version":          {[]string{"--version"}, 0, "rootwell-deliver ", ""},
		"its licences":         {[]string{"--licences"}, 0, "Rootwell is free software under the GNU Affero", ""},
		"add as a user":        {[]string{"add"}, 1, "", "rootwell-deliver: only root"},
		"list as a user":       {[]string{"list"}, 1, "", "rootwell-deliver: only root"},
		"remove as a user":     {[]string{"remove", "shop.example.com"}, 1, "", "rootwell-deliver: only root"},
		"repair as a user":     {[]string{"repair"}, 1, "", "rootwell-deliver: only root"},
		"serve as a user":      {[]string{"serve"}, 1, "", "rootwell-deliver: only root"},
		"finish as a user":     {[]string{"finish"}, 1, "", "rootwell-deliver: only root"},
	} {
		var out, bad bytes.Buffer
		status := run(t.Context(), onserver.New(), 1000, c.args, nothing, &out, &bad)
		if status != c.status || !strings.HasPrefix(out.String(), c.out) || !strings.HasPrefix(bad.String(), c.bad) || c.out == "" && out.Len() > 0 || c.bad == "" && bad.Len() > 0 {
			t.Errorf("%s: %d\n%.200s\n%.200s", name, status, out.String(), bad.String())
		}
		if c.status == 0 {
			if status := run(t.Context(), onserver.New(), 1000, c.args, nothing, broken{}, &bad); status != 1 {
				t.Errorf("%s on a full output: %d", name, status)
			}
		}
	}
	// systemd gives it a connection. Without one it does nothing, and says so.
	var out, bad bytes.Buffer
	if status := run(t.Context(), onserver.New(), 0, []string{"serve"}, nothing, &out, &bad); status != 1 || out.Len() > 0 || !strings.HasPrefix(bad.String(), "rootwell-deliver: ") {
		t.Errorf("serve without a connection: %d\n%s\n%s", status, out.String(), bad.String())
	}
}

// A person at a question ends "add" at once; what systemd starts ends its work first.
func TestHowLongACommandMayTake(t *testing.T) {
	if until([]string{"add"}).Done() != nil {
		t.Error(`"add" does not end when a person ends it`)
	}
	var all []context.Context
	for _, args := range [][]string{nil, {"serve"}, {"finish"}, {"list"}, {"repair"}, {"remove", "shop.example.com"}} {
		ctx := until(args)
		if ctx.Err() != nil {
			t.Errorf("%q is over before it begins", args)
		}
		all = append(all, ctx)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	for _, ctx := range all {
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("it is not told that it has to end")
		}
	}
}
