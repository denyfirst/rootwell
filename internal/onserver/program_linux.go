package onserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os/exec"
	"slices"
	"strings"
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
	var out bounded
	cmd.Stdout = &out
	err := cmd.Run()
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
type state struct{ known, running, ended, reloads bool }

func (s *Server) state(ctx context.Context, p place) (state, error) {
	if p.Container != "" {
		said, err := s.run(ctx, docker, "inspect", "--type=container", "--format={{.State.Running}}", "--", p.Container)
		if err != nil {
			return state{}, err
		}
		running := strings.TrimSpace(said) == "true"
		return state{known: true, running: running, ended: !running, reloads: true}, nil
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

// tell has the program of p read its files. A place without one needs nothing.
func (s *Server) tell(ctx context.Context, p place) error {
	ctx, cancel := context.WithTimeout(ctx, s.waits.tell)
	defer cancel()
	if p.Container != "" {
		_, err := s.run(ctx, docker, "kill", "--signal=HUP", "--", p.Container)
		return err
	}
	is, err := s.state(ctx, p)
	if err != nil {
		return err
	}
	do := "restart"
	if is.reloads && is.running {
		do = "reload"
	}
	_, err = s.run(ctx, systemctl, do, "--", p.Unit)
	return err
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
// that showed its certificate alone before never sends them, and is no worse for it.
func (s shown) whole(below []string, before shown) bool {
	return len(s) == 1 && len(before) == 1 || !slices.ContainsFunc(below, func(f string) bool { return !slices.Contains(s, f) })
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
	var out shown
	err = tls.Client(conn, &tls.Config{
		MinVersion: tls.VersionTLS12, ServerName: as, SessionTicketsDisabled: true,
		// It is compared, and trusted for nothing: nothing is sent.
		InsecureSkipVerify: true, // #nosec G402 -- on this server, and only to see which certificate is shown
		VerifyConnection: func(is tls.ConnectionState) error {
			if len(is.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			for _, c := range is.PeerCertificates {
				out = append(out, fingerprint(c.Raw))
			}
			return nil
		},
	}).HandshakeContext(ctx)
	// A server that asks for the visitor's own certificate ends it after that.
	if out != nil {
		return out, nil
	}
	return nil, err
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
