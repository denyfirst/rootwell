package onserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The programs this one starts, by their whole paths.
const (
	systemctl = "/usr/bin/systemctl"
	docker    = "/usr/bin/docker"

	maxOutput = 8 << 20
)

// run starts program and returns what it writes. It gets nothing of the environment
// of this one, and no input.
func run(ctx context.Context, program string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, program, args...) // #nosec G204 G702 -- a fixed program, and arguments that place.valid held to a name
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER="}
	cmd.WaitDelay = time.Second
	var out, problems bounded
	cmd.Stdout, cmd.Stderr = &out, &problems
	err := cmd.Run()
	if err != nil {
		err = fmt.Errorf("%s: %w: %.300q", strings.Join(append([]string{program}, args...), " "), err, problems.first.String())
	}
	return out.first.String(), err
}

// bounded keeps the first maxOutput bytes, and drops the rest.
type bounded struct{ first bytes.Buffer }

func (b *bounded) Write(p []byte) (int, error) {
	if room := maxOutput - b.first.Len(); room > 0 {
		b.first.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// state is what the server says of a program. One that is ended does not come back by
// itself.
type state struct {
	known, running, ended, reloads bool
	process                        int // the first one of a container
}

func (s *Server) state(ctx context.Context, p place) (state, error) {
	if p.Container != "" {
		said, err := s.run(ctx, docker, "inspect", "--type=container", "--format={{.State.Running}} {{.State.Restarting}} {{.State.Pid}}", "--", p.Container)
		if err != nil {
			return state{}, err
		}
		// Docker calls one that it starts again and again "running" too.
		out := state{known: true, reloads: true}
		words := strings.Fields(said)
		if len(words) != 3 {
			return state{}, fmt.Errorf("docker said %.100q", said)
		}
		out.process, _ = strconv.Atoi(words[2])
		out.running = words[0] == "true" && words[1] != "true" && out.process > 1
		out.ended = words[0] != "true" && words[1] != "true"
		return out, nil
	}
	said, err := s.run(ctx, systemctl, "show", "--property=LoadState,ActiveState,CanReload", "--", p.Unit)
	if err != nil {
		return state{}, err
	}
	var out state
	for line := range strings.Lines(said) {
		switch strings.TrimSpace(line) {
		case "LoadState=loaded":
			out.known = true
		case "ActiveState=active", "ActiveState=reloading":
			out.running = true
		case "ActiveState=inactive", "ActiveState=failed":
			out.ended = true
		case "CanReload=yes":
			out.reloads = true
		}
	}
	return out, nil
}

// networks are those the container of p is in, for a place that is looked at.
func (s *Server) networks(ctx context.Context, p place) ([]string, error) {
	if p.Container == "" || p.Look == "" {
		return nil, nil
	}
	names, err := s.run(ctx, docker, "inspect", "--type=container", "--format={{range $name, $of := .NetworkSettings.Networks}}{{$name}} {{end}}", "--", p.Container)
	if err != nil {
		return nil, err
	}
	all := strings.Fields(names)
	if len(all) == 0 {
		return nil, nil
	}
	said, err := s.run(ctx, docker, append([]string{"network", "inspect", "--format={{range .IPAM.Config}}{{.Subnet}} {{end}}", "--"}, all...)...)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range strings.Fields(said) {
		if len(out) < maxNetworks && validNetwork(n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// errSlow is a program that starts anew, and is at it still when its time is over.
var errSlow = errors.New("it takes longer than a minute")

// tell has the program of p read its files, and starts one that has ended. A place
// without one needs nothing.
func (s *Server) tell(ctx context.Context, p place) error {
	whole := ctx
	ctx, cancel := context.WithTimeout(ctx, s.waits.tell)
	defer cancel()
	is, err := s.state(ctx, p)
	switch {
	case err != nil:
		return err
	case p.Container != "" && is.running:
		// Not "docker kill": after that, whatever the signal, Docker does not start the
		// container again with the server.
		return s.signal(is.process, func() bool {
			now, err := s.state(ctx, p)
			return err == nil && now.process == is.process
		})
	case p.Container != "":
		_, err = s.run(ctx, docker, "restart", "--", p.Container)
	case is.reloads && is.running:
		_, err = s.run(ctx, systemctl, "reload", "--", p.Unit)
		return err
	default:
		// One that failed five times within ten seconds, systemd starts no more until this.
		_, _ = s.run(ctx, systemctl, "reset-failed", "--", p.Unit)
		_, err = s.run(ctx, systemctl, "restart", "--", p.Unit)
	}
	if err != nil && ctx.Err() != nil && whole.Err() == nil {
		return errSlow
	}
	return err
}

// hangUp sends the process the signal HUP, as long as still says that it is the one that
// was asked for: its number may be another's by now.
func hangUp(process int, still func() bool) error {
	p, err := os.FindProcess(process) // this holds the process, and not its number
	if err != nil {
		return err
	}
	defer func() { _ = p.Release() }()
	if !still() {
		return errors.New("the container was started anew meanwhile")
	}
	return p.Signal(syscall.SIGHUP)
}

// shown are the fingerprints of what a program shows: its certificate, and those that
// lead to the root of it. There are none when it does not answer.
type shown []string

// leaf is the certificate itself, or "".
func (s shown) leaf() string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

// whole reports whether all of below, which lead to the root, are shown too. A program
// that never sends them is no worse for it.
func (s shown) whole(below []string, never bool) bool {
	return len(s) == 1 && never || !slices.ContainsFunc(below, func(f string) bool { return !slices.Contains(s, f) })
}

const lookTimeout = 5 * time.Second

// look returns what a program shows at the address at, when it is asked for as.
func look(ctx context.Context, at, as string) (shown, error) {
	ctx, cancel := context.WithTimeout(ctx, lookTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", at)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// Nobody is trusted here, not even who this server trusts. So every certificate is
	// refused, and the connection ends before anything is said on it. The one that was
	// refused is the one that is shown.
	err = tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: as, RootCAs: x509.NewCertPool()}).HandshakeContext(ctx)
	var refused *tls.CertificateVerificationError
	if !errors.As(err, &refused) {
		return nil, err
	}
	var out shown
	for _, c := range refused.UnverifiedCertificates {
		out = append(out, fingerprint(c.Raw))
	}
	return out, nil
}

// shows reports what the program of p shows: nothing when it does not answer.
func (s *Server) shows(ctx context.Context, p place) shown {
	out, err := s.look(ctx, p.Look, p.As)
	if err != nil {
		return nil
	}
	return out
}

// until looks until the program shows the certificate want, has ended, or its time is
// over, and returns what it showed last.
func (s *Server) until(ctx context.Context, p place, want string) shown {
	end := time.Now().Add(s.waits.show)
	for {
		out := s.shows(ctx, p)
		if out.leaf() == want || ctx.Err() != nil || !time.Now().Before(end) {
			return out
		}
		if out == nil { // the website is away while this waits
			if is, err := s.state(ctx, p); err == nil && is.ended {
				return nil
			}
		}
		time.Sleep(s.waits.between)
	}
}
