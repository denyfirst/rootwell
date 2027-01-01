package onserver

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"slices"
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
		one := handover.Place{Name: p.name, Names: p.Names, Files: p.files(), Program: p.readers(), Looks: p.Look != ""}
		if len(one.Program) > 500 { // a page has to show it
			one.Program = p.program()
		}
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

// put puts the certificate of q in its place, and has the programs there show it.
func (s *Server) put(ctx context.Context, q handover.Request) handover.Result {
	free, err := s.lock(ctx)
	if errors.Is(err, errBusy) {
		return handover.Busy
	}
	if err != nil {
		s.problem(q.Place, err)
		return handover.NoPlace
	}
	defer free()
	p, err := s.place(q.Place)
	if err != nil {
		s.problem(q.Place, err)
		return handover.NoPlace
	}
	result, changed := s.putIn(ctx, p, q)
	taken := func() bool { return result == handover.Shown || result == handover.Placed }
	if len(p.Also) == 0 || !taken() && !changed {
		return result
	}
	// The others read the same files, once these are to stay. Their time is longer than
	// that of one, so that one which is at it still is told from one that says no.
	rest, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*s.waits.tell)
	defer cancel()
	refused := false
	for _, other := range p.others() {
		if is, err := s.state(rest, other); err == nil && is.ended {
			continue // it reads them when it starts
		}
		if err := s.tell(rest, other); err != nil && !errors.Is(err, errSlow) {
			s.problem(p.name, err)
			refused = true
		}
	}
	if result == handover.Unseen { // one of them may be the one that shows it
		result, _ = s.putIn(ctx, p, q)
	}
	if refused && taken() {
		return handover.Partly
	}
	return result
}

// putIn does it for the files of p and the first program that reads them. changed says
// that new files stay there which were not there before.
func (s *Server) putIn(ctx context.Context, p place, q handover.Request) (result handover.Result, changed bool) {
	next, err := newPair(q.Chain, q.Key)
	defer next.clear()
	switch now := s.now(); {
	case err != nil || !forServers(next.leaf):
		return handover.Unfit, false
	case !validAt(next.leaf, now):
		return handover.NotNow, false
	case !handover.Covers(next.leaf, p.Names):
		return handover.OtherNames, false
	}
	files, close, err := s.open(p)
	if err != nil {
		s.problem(p.name, err)
		return handover.NoFiles, false
	}
	defer close()
	is, untried, err := s.mend(files)
	if err != nil {
		s.problem(p.name, err)
		return handover.NoFiles, false
	}
	want := leafOf{Leaf: next.leaf, Fingerprint: fingerprint(next.leaf.Raw), With: next.with}
	there := is.Fingerprint == want.Fingerprint
	lasts := validAt(is.Leaf, s.now())
	// A program that showed its certificate alone, though others lay beside it, never sends
	// them. What it was given first says so, also when it is asked again.
	given := is.With
	if there {
		want = is // what is in the file is what can be shown
		given = nil
		if was, err := load(files, names(files, file.previous)...); err == nil {
			given = was.With
		}
	}
	switch {
	case there:
	case len(q.Was) > 0 && !slices.Contains(q.Was, is.Fingerprint):
		return handover.Changed, false
	// By when it was issued, and not by its end: who goes from a year to 45 days does not
	// go back. One that a server made for itself, or that is over, is no better for being
	// made later.
	case lasts && !selfIssued(is.Leaf) && next.leaf.NotBefore.Before(is.Leaf.NotBefore):
		return handover.Older, false
	}

	runs := state{running: true}
	if p.Unit != "" || p.Container != "" {
		// A program nobody can ask about is told all the same, and then says no.
		if runs, err = s.state(ctx, p); err != nil {
			s.problem(p.name, err)
			runs = state{running: true, reloads: true}
		}
	}
	var before shown
	if p.Look != "" {
		before = s.shows(ctx, p)
	}
	never := len(before) == 1 && len(given) > 0
	if there && before.leaf() == want.Fingerprint && before.whole(want.With, never) {
		return s.done(files, untried, handover.Shown), false
	}
	if !there {
		if untried { // somebody else put this one there since
			if err := s.accept(files); err != nil {
				s.problem(p.name, err)
				return handover.NotWritten, false
			}
		}
		content := [][]byte{next.certificate, next.key}
		if len(files) == 1 {
			both := append(append([]byte{}, next.certificate...), next.key...)
			defer clear(both)
			content = [][]byte{both}
		}
		if err := s.replace(files, content...); err != nil {
			s.problem(p.name, err)
			// Mended, it is one or the other.
			if is, _, err = s.mend(files); err != nil || is.Fingerprint != want.Fingerprint {
				return handover.NotWritten, false
			}
		}
		untried = true
	}
	if !runs.running {
		return s.done(files, untried, handover.Stopped), !there
	}
	if !untried && !runs.reloads {
		// It started with these files, or a person has to start it anew: it is not taken
		// away from who uses it for nothing.
		if p.Look == "" {
			return handover.Placed, false
		}
		switch now := s.until(ctx, p, want.Fingerprint); {
		case now.leaf() != want.Fingerprint:
			return handover.Unseen, false
		case !now.whole(want.With, never):
			return handover.Alone, false
		}
		return handover.Shown, false
	}
	result = s.use(ctx, p, files, want, before, change{reloads: runs.reloads, untried: untried, lasts: lasts, never: never})
	if !there {
		now, err := s.current(p)
		changed = err == nil && now.Fingerprint == want.Fingerprint
	}
	return result, changed
}

// change is what use has to know of the files it is called for.
type change struct {
	reloads bool // the program reads them while it runs
	untried bool // those before are kept, and can come back
	lasts   bool // the certificate before is still valid
	never   bool // the program never sends those that lead to the root
}

// done ends a request after which the new files stay.
func (s *Server) done(files []file, untried bool, result handover.Result) handover.Result {
	if untried {
		if err := s.accept(files); err != nil {
			s.problem("the files before", err)
			return handover.NotWritten
		}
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
	var err error
	if p.reads() {
		err = s.tell(ctx, p)
		s.problem(p.name, err)
	}
	// One that is at it still can be looked at.
	if err == nil || errors.Is(err, errSlow) && p.Look != "" {
		if p.Look == "" {
			return s.done(files, c.untried, handover.Placed)
		}
		failed = handover.Silent
		switch now := s.until(ctx, p, want.Fingerprint); {
		case now.leaf() == want.Fingerprint && now.whole(want.With, c.never):
			return s.done(files, c.untried, handover.Shown)
		case now.leaf() == want.Fingerprint:
			// Its settings name another file for those that lead to the root, and go on with
			// the old ones. Many programs would not trust the website. One that was shown alone
			// before was no better.
			if failed = handover.Alone; !c.lasts || len(before) < 2 {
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
	s.problem(p.name, s.tell(ctx, p))
	if before != nil && s.until(ctx, p, before.leaf()) == nil {
		return handover.Down
	}
	if is, _ := s.state(ctx, p); before == nil && !is.running {
		return handover.Down
	}
	return failed
}

// Finish ends what was begun when the server was switched off. It is for the start of
// the server, before the programs that read the files. A certificate that none of them
// was seen to take gives way to the one before, as long as that one is valid: Rootwell
// had no answer, and hands it over again.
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
			var untried bool
			if _, untried, err = s.mend(files); err == nil && untried {
				if was, lost := load(files, names(files, file.before)...); lost == nil && validAt(was.Leaf, s.now()) {
					err = s.back(files)
				}
			}
			close()
		}
		if err != nil {
			failed = append(failed, errors.New(p.name+": "+err.Error()))
		}
	}
	return errors.Join(failed...)
}
