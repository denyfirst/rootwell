package onserver

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"time"

	"github.com/denyfirst/rootwell/internal/handover"
)

// whole is how long all of a request may take. Rootwell waits a little longer.
const whole = 4 * time.Minute

// ErrNoSocket says that the program was started by hand.
var ErrNoSocket = errors.New("systemd starts this, when Rootwell has a certificate to put in place")

// Serve answers one request that comes in on the socket in, as systemd gives it.
func (s *Server) Serve(ctx context.Context, in *os.File) error {
	conn, err := net.FileConn(in)
	if err != nil {
		return ErrNoSocket
	}
	defer conn.Close()
	if _, ok := conn.(*net.UnixConn); !ok {
		return ErrNoSocket
	}
	return s.serve(ctx, conn)
}

func (s *Server) serve(ctx context.Context, conn net.Conn) error {
	ctx, cancel := context.WithTimeout(ctx, whole)
	defer cancel()
	if err := conn.SetReadDeadline(time.Now().Add(s.waits.read)); err != nil {
		return err
	}
	q, err := handover.ReadRequest(conn)
	defer clear(q.Key)
	var a handover.Answer
	switch {
	case err != nil:
		a.Result = handover.Misunderstood
	case q.Do == handover.List:
		a = s.list()
	default:
		a.Result = s.put(ctx, q)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(s.waits.read)); err != nil {
		return err
	}
	return handover.WriteAnswer(conn, a)
}

// list says which places there are.
func (s *Server) list() handover.Answer {
	all, _, err := s.places()
	if err != nil {
		return handover.Answer{Result: handover.NoFiles}
	}
	a := handover.Answer{Result: handover.Listed}
	for _, p := range all {
		one := handover.Place{Name: p.name, Names: p.Names, Files: p.files(), Program: p.program(), Looks: p.Look != ""}
		if is, err := s.current(p); err == nil {
			one.Certificate, one.Ends = is.Fingerprint, is.Leaf.NotAfter
		}
		a.Places = append(a.Places, one)
	}
	return a
}

// current reads the certificate that is in p, and changes nothing.
func (s *Server) current(p place) (leafOf, error) {
	files, close, err := s.open(p)
	if err != nil {
		return leafOf{}, err
	}
	defer close()
	return load(files, names(files, file.current)...)
}

// put puts the certificate of q in its place, and has the program there show it.
func (s *Server) put(ctx context.Context, q handover.Request) handover.Result {
	free, err := s.lock(ctx)
	if errors.Is(err, errBusy) {
		return handover.Busy
	}
	if err != nil {
		return handover.NoPlace
	}
	defer free()
	p, err := s.place(q.Place)
	if err != nil {
		return handover.NoPlace
	}
	next, err := newPair(q.Chain, q.Key)
	defer next.clear()
	switch now := s.now(); {
	case err != nil || !forServers(next.leaf):
		return handover.Unfit
	case !validAt(next.leaf, now):
		return handover.NotNow
	case !handover.Covers(next.leaf, p.Names):
		return handover.OtherNames
	}
	files, close, err := s.open(p)
	if err != nil {
		return handover.NoFiles
	}
	defer close()
	is, untried, err := s.mend(files)
	if err != nil {
		return handover.NoFiles
	}
	want := leafOf{Leaf: next.leaf, Fingerprint: fingerprint(next.leaf.Raw), With: next.with}
	there := is.Fingerprint == want.Fingerprint
	if there {
		want = is // what is in the file is what can be shown
	}
	lasts := validAt(is.Leaf, s.now())
	// By when it was issued, and not by its end: who goes from a year to 45 days does
	// not go back.
	if !there && next.leaf.NotBefore.Before(is.Leaf.NotBefore) {
		return handover.Older
	}

	runs := state{running: true}
	if p.Unit != "" || p.Container != "" {
		// A program nobody can ask about is told all the same, and then says no.
		if runs, err = s.state(ctx, p); err != nil {
			runs = state{running: true, reloads: true}
		}
	}
	var before shown
	if p.Look != "" {
		if before = s.shows(ctx, p); there && before.leaf() == want.Fingerprint && before.whole(want.With, before) {
			return s.done(files, untried, handover.Shown)
		}
	}
	if !there {
		if untried { // somebody else put this one there since
			if s.accept(files) != nil {
				return handover.NotWritten
			}
		}
		content := [][]byte{next.certificate, next.key}
		if len(files) == 1 {
			both := append(append([]byte{}, next.certificate...), next.key...)
			defer clear(both)
			content = [][]byte{both}
		}
		if err := s.replace(files, content...); err != nil {
			// Mended, it is one or the other.
			if is, _, err = s.mend(files); err != nil || is.Fingerprint != want.Fingerprint {
				return handover.NotWritten
			}
		}
		untried = true
	}
	if !runs.running {
		return s.done(files, untried, handover.Stopped)
	}
	if !untried && !runs.reloads {
		// It started with these files, or a person has to start it anew: it is not taken
		// away from who uses it for nothing.
		if p.Look == "" {
			return handover.Placed
		}
		switch now := s.until(ctx, p, want.Fingerprint); {
		case now.leaf() != want.Fingerprint:
			return handover.Unseen
		case !now.whole(want.With, before):
			return handover.Alone
		}
		return handover.Shown
	}
	return s.use(ctx, p, files, want, before, change{reloads: runs.reloads, untried: untried, lasts: lasts})
}

// change is what use has to know of the files it is called for.
type change struct {
	reloads bool // the program reads them while it runs
	untried bool // those before are kept, and can come back
	lasts   bool // the certificate before is still valid
}

// done ends a request after which the new files stay.
func (s *Server) done(files []file, untried bool, result handover.Result) handover.Result {
	if untried && s.accept(files) != nil {
		return handover.NotWritten
	}
	return result
}

// use has the program of p read the new files, and looks what it shows. When it does
// not take them, or shows nothing where it showed something before, those that were
// there come back, if they are kept.
func (s *Server) use(ctx context.Context, p place, files []file, want leafOf, before shown, c change) handover.Result {
	failed := handover.Refused
	if !c.reloads { // it did not start with them
		failed = handover.Silent
	}
	if p.Unit == "" && p.Container == "" || s.tell(ctx, p) == nil {
		if p.Look == "" {
			return s.done(files, c.untried, handover.Placed)
		}
		failed = handover.Silent
		switch now := s.until(ctx, p, want.Fingerprint); {
		case now.leaf() == want.Fingerprint && now.whole(want.With, before):
			return s.done(files, c.untried, handover.Shown)
		case now.leaf() == want.Fingerprint:
			// Its settings name another file for those that lead to the root, and go on with
			// the old ones. Many programs would not trust the website.
			if failed = handover.Alone; !c.lasts || before == nil {
				return s.done(files, c.untried, failed)
			}
		case now != nil || before == nil:
			return s.done(files, c.untried, handover.Unseen)
		}
	}
	if !c.untried {
		return failed
	}
	ctx = context.WithoutCancel(ctx) // each of these has a time of its own
	if s.back(files) != nil {
		if _, _, err := s.mend(files); err != nil {
			return handover.Down
		}
	}
	// It may say no again, for a fault in its own settings, and go on as before.
	_ = s.tell(ctx, p)
	if before != nil && s.until(ctx, p, before.leaf()) == nil {
		return handover.Down
	}
	if is, err := s.state(ctx, p); before == nil && (p.Unit != "" || p.Container != "") && (err != nil || !is.running) {
		return handover.Down
	}
	return failed
}

// Finish ends what was begun when the server was switched off. It is for the start of
// the server, before the programs that read the files.
func (s *Server) Finish() error {
	free, err := s.lock(context.Background())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer free()
	all, _, err := s.places()
	if err != nil {
		return err
	}
	var failed []error
	for _, p := range all {
		files, close, err := s.open(p)
		if err == nil {
			_, _, err = s.mend(files)
			close()
		}
		if err != nil {
			failed = append(failed, errors.New(p.name+": "+err.Error()))
		}
	}
	return errors.Join(failed...)
}
