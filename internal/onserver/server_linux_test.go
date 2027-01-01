package onserver

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/handover"
)

const (
	theCertificate = "/etc/ssl/shop.crt"
	theKey         = "/etc/ssl/keys/shop.key"
	both           = "/etc/haproxy/certs/shop.pem"
	at             = "127.0.0.1:443"
)

// web is a program that reads the files of a place when it is told to, as nginx does.
type web struct {
	t *testing.T
	s *Server
	p place
	// running, reloads and known are what systemd says of it.
	stopped, restarts, unknown bool
	limited                    bool              // systemd starts it no more until it is told to forget
	refuses                    func(leafOf) bool // takes no such certificate
	dies                       func(leafOf) bool // takes it, and answers no more
	elsewhere                  string            // what it shows, whatever is in the files
	chain                      []string          // those to its root come from another file
	shows                      string
	with                       []string
	told                       []string
	late                       int              // so many looks find nobody yet
	others                     map[string]error // other programs of the place, and what they say to a reload
	heard                      []string         // who of them was told
}

func (w *web) read(do string) error {
	w.told = append(w.told, do)
	is, err := w.s.current(w.p)
	if err != nil {
		w.t.Errorf("told to read files that are no pair: %v", err)
		return err
	}
	if w.refuses != nil && w.refuses(is) {
		if do == "restart" {
			w.shows, w.stopped = "", true
		}
		return errors.New("exit status 1")
	}
	w.stopped = false
	if w.shows, w.with = is.Fingerprint, is.With; w.dies != nil && w.dies(is) {
		w.shows, w.stopped = "", true
	}
	return nil
}

func (w *web) run(ctx context.Context, program string, args ...string) (string, error) {
	line := strings.Join(append([]string{program}, args...), " ")
	switch line {
	case "/usr/bin/systemctl show --property=LoadState,ActiveState,CanReload -- nginx.service":
		said := map[bool]string{true: "LoadState=not-found\n", false: "LoadState=loaded\n"}[w.unknown]
		said += map[bool]string{true: "ActiveState=inactive\n", false: "ActiveState=active\n"}[w.stopped]
		return said + map[bool]string{true: "CanReload=no\n", false: "CanReload=yes\n"}[w.restarts], nil
	case "/usr/bin/systemctl reload -- nginx.service":
		return "", w.read("reload")
	case "/usr/bin/systemctl restart -- nginx.service":
		if w.limited {
			return "", errors.New("start request repeated too quickly")
		}
		err := w.read("restart")
		w.limited = err != nil
		return "", err
	case "/usr/bin/systemctl reset-failed -- nginx.service":
		w.limited = false
		return "", nil
	case "/usr/bin/docker inspect --type=container --format={{.State.Running}} {{.State.Restarting}} {{.State.Pid}} -- web":
		return map[bool]string{true: "false false 0\n", false: "true false 4321\n"}[w.stopped], nil
	case "/usr/bin/docker restart -- web":
		return "", w.read("restart")
	}
	for name, err := range w.others {
		container := strings.HasPrefix(name, inDocker)
		switch line {
		case "/usr/bin/systemctl show --property=LoadState,ActiveState,CanReload -- " + name:
			if errors.Is(err, errOut) {
				return "LoadState=loaded\nActiveState=inactive\nCanReload=no\n", nil
			}
			if errors.Is(err, errLong) {
				return "LoadState=loaded\nActiveState=active\nCanReload=no\n", nil
			}
			return "LoadState=loaded\nActiveState=active\nCanReload=yes\n", nil
		case "/usr/bin/systemctl reload -- " + name:
			w.heard = append(w.heard, name)
			return "", err
		case "/usr/bin/systemctl reset-failed -- " + name:
			return "", nil
		case "/usr/bin/systemctl restart -- " + name:
			w.heard = append(w.heard, name)
			<-ctx.Done()
			return "", ctx.Err()
		case "/usr/bin/docker inspect --type=container --format={{.State.Running}} {{.State.Restarting}} {{.State.Pid}} -- " + strings.TrimPrefix(name, inDocker):
			if container {
				return "true false 77\n", nil
			}
		}
	}
	w.t.Errorf("ran %q", line)
	return "", errors.New("not a program of this server")
}

// errOut is a program that does not run.
var errOut = errors.New("it does not run")

// errLong is one that does not read its files while it runs, and takes long to start.
var errLong = errors.New("it takes long")

// signal is a process that is sent HUP.
func (w *web) signal(process int, still func() bool) error {
	switch {
	case !still():
		w.t.Error("the container is another one by now")
	case process == 77:
		w.heard = append(w.heard, "docker:cache")
		return w.others["docker:cache"]
	case process != 4321:
		w.t.Errorf("a signal for process %d", process)
	}
	return w.read("signal")
}

func (w *web) look(_ context.Context, where, as string) (shown, error) {
	if where != at || as != "shop.example.com" {
		w.t.Errorf("looked at %s for %s", where, as)
	}
	if w.late > 0 {
		w.late--
		return nil, syscall.ECONNREFUSED
	}
	if w.elsewhere != "" {
		return shown{w.elsewhere}, nil
	}
	if w.shows == "" {
		return nil, syscall.ECONNREFUSED
	}
	with := w.with
	if w.chain != nil {
		with = w.chain
	}
	return append(shown{w.shows}, with...), nil
}

// newServer is a server in a folder of the test, with one place in it.
func newServer(t *testing.T, p place, now issued) (*Server, *web) {
	t.Helper()
	s := &Server{base: t.TempDir(), owner: uint32(os.Getuid()), now: func() time.Time { return noon }, cut: func() {}, deaf: func() {}, log: &strings.Builder{},
		waits: waits{tell: time.Second, show: 20 * time.Millisecond, between: time.Millisecond, lock: 20 * time.Millisecond, read: time.Second}}
	p.name = "shop.example.com"
	if p.Names == nil {
		p.Names = []string{"shop.example.com"}
	}
	w := &web{t: t, s: s, p: p, shows: now.fingerprint(), with: now.below()}
	s.run, s.look, s.signal = w.run, w.look, w.signal
	if p.Key == "" {
		write(t, s, p.Certificate, now.certificate()+now.private(), 0o600)
	} else {
		write(t, s, p.Certificate, now.certificate(), 0o644)
		write(t, s, p.Key, now.private(), 0o640)
	}
	if !p.valid() {
		t.Fatal("the place of the test is none")
	}
	write(t, s, Places+"/shop.example.com.json", p.written(), 0o644)
	return s, w
}

func write(t *testing.T, s *Server, name, content string, mode fs.FileMode) {
	t.Helper()
	if err := errors.Join(os.MkdirAll(filepath.Dir(s.at(name)), 0o755), os.WriteFile(s.at(name), []byte(content), mode), os.Chmod(s.at(name), mode)); err != nil {
		t.Fatal(err)
	}
}

// tree is every file of the server with what is in it, but for the places.
func tree(t *testing.T, s *Server) map[string]string {
	t.Helper()
	out := map[string]string{}
	if err := filepath.WalkDir(s.base, func(at string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(at, s.at(Places)) {
			return err
		}
		if d.Type() == fs.ModeSymlink {
			to, err := os.Readlink(at)
			out[strings.TrimPrefix(at, s.base)] = "to " + to
			return err
		}
		data, err := os.ReadFile(at)
		out[strings.TrimPrefix(at, s.base)] = string(data)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func request(i issued) handover.Request {
	return handover.Request{Version: handover.Version, Do: handover.Put, Place: "shop.example.com", Chain: i.chain, Key: i.key}
}

// kinds are the places a certificate goes to: two files, or one.
func kinds() map[string]place {
	return map[string]place{
		"two files": {Certificate: theCertificate, Key: theKey, Unit: "nginx.service", Look: at, As: "shop.example.com"},
		"one file":  {Certificate: both, Unit: "nginx.service", Look: at, As: "shop.example.com"},
	}
}

// holds are the files of p with i in them.
func holds(p place, i issued) map[string]string {
	if p.Key == "" {
		return map[string]string{p.Certificate: i.certificate() + i.private()}
	}
	return map[string]string{p.Certificate: i.certificate(), p.Key: i.private()}
}

// hidden are the names of the files of p that are kept beside them.
func hidden(p place, which string, i issued) map[string]string {
	out := map[string]string{}
	for name, content := range holds(p, i) {
		out[filepath.Join(filepath.Dir(name), "."+filepath.Base(name)+".rootwell-"+which)] = content
	}
	return out
}

func same(t *testing.T, s *Server, want ...map[string]string) {
	t.Helper()
	all := map[string]string{}
	for _, w := range want {
		for name, content := range w {
			all[name] = content
		}
	}
	is := tree(t, s)
	for name, content := range is {
		if all[name] != content {
			t.Errorf("%s is there, or holds something else", name)
		}
	}
	for name := range all {
		if _, ok := is[name]; !ok {
			t.Errorf("%s is missing", name)
		}
	}
}

func TestACertificateIsPutInItsPlace(t *testing.T) {
	a := newAuthorities(t)
	old, next, third := a.issue(t, since(30), "shop.example.com"), a.issue(t, since(2), "shop.example.com"), a.issue(t, nil, "shop.example.com", "www.shop.example.com")
	for name, p := range kinds() {
		for program, change := range map[string]func(*place, *web){
			"reload":    func(*place, *web) {},
			"restart":   func(_ *place, w *web) { w.restarts = true },
			"signal":    func(p *place, _ *web) { p.Unit, p.Container = "", "web" },
			"unwatched": func(p *place, _ *web) { p.Look, p.As = "", "" },
			"nobody":    func(p *place, _ *web) { p.Unit, p.Look, p.As = "", "", "" },
		} {
			t.Run(name+", "+program, func(t *testing.T) {
				p := p
				change(&p, &web{})
				s, w := newServer(t, p, old)
				change(&place{}, w)
				told, want := []string{program}, handover.Shown
				again := []string(nil) // where it can be seen, nothing is left to do
				switch program {
				case "unwatched":
					told, want = []string{"reload"}, handover.Placed
					again = told
				case "nobody":
					told, want = nil, handover.Placed
				}
				if got := s.put(t.Context(), request(next)); got != want || !slices.Equal(w.told, told) {
					t.Fatalf("%s, and told the program %q", got, w.told)
				}
				same(t, s, holds(p, next), hidden(p, "previous", old))
				w.told = nil
				if got := s.put(t.Context(), request(next)); got != want || !slices.Equal(w.told, again) {
					t.Fatalf("%s the second time, and told the program %q", got, w.told)
				}
				same(t, s, holds(p, next), hidden(p, "previous", old))
				if got := s.put(t.Context(), request(third)); got != want {
					t.Fatal(got)
				}
				same(t, s, holds(p, third), hidden(p, "previous", next))
			})
		}
	}
}

// The website is away while a program that does not start with the new certificate is
// waited for.
func TestAProgramThatEndedIsNotWaitedFor(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	for name, c := range map[string]struct {
		change func(*place)
		told   []string
	}{
		"a service": {func(*place) {}, []string{"reload", "restart"}},
		// The signal ended it, and another one would reach nobody.
		"a container": {func(p *place) { p.Unit, p.Container = "", "web" }, []string{"signal", "restart"}},
	} {
		p := kinds()["two files"]
		c.change(&p)
		s, w := newServer(t, p, old)
		s.waits.show = time.Minute
		w.dies = func(is leafOf) bool { return is.Fingerprint == next.fingerprint() }
		began := time.Now()
		if got := s.put(t.Context(), request(next)); got != handover.Silent || time.Since(began) > 30*time.Second {
			t.Errorf("%s: %s after %v", name, got, time.Since(began))
		}
		if same(t, s, holds(p, old)); w.shows != old.fingerprint() || !slices.Equal(w.told, c.told) {
			t.Errorf("%s was told %q, and shows %q", name, w.told, w.shows)
		}
	}
}

// A program that has to be started anew is not away again and again.
func TestAProgramIsNotRestartedForNothing(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	for kind, p := range kinds() {
		for name, c := range map[string]struct {
			unseen      bool
			first, then handover.Result
		}{"it shows another": {false, handover.Unseen, handover.Unseen}, "nobody can look": {true, handover.Placed, handover.Placed}} {
			t.Run(kind+", "+name, func(t *testing.T) {
				p := p
				if c.unseen {
					p.Look, p.As = "", ""
				}
				s, w := newServer(t, p, old)
				w.restarts, w.elsewhere = true, old.fingerprint()
				if got := s.put(t.Context(), request(next)); got != c.first || !slices.Equal(w.told, []string{"restart"}) {
					t.Fatalf("%s, and told the program %q", got, w.told)
				}
				for range 2 {
					if got := s.put(t.Context(), request(next)); got != c.then || len(w.told) != 1 {
						t.Errorf("%s, and told the program %q", got, w.told)
					}
				}
				if w.elsewhere = ""; !c.unseen {
					if got := s.put(t.Context(), request(next)); got != handover.Shown || len(w.told) != 1 {
						t.Errorf("%s once a person mended it, and told the program %q", got, w.told)
					}
				}
				same(t, s, holds(p, next), hidden(p, "previous", old))
			})
		}
	}
}

func TestOwnerRightsAndAccessListStay(t *testing.T) {
	a := newAuthorities(t)
	p := kinds()["two files"]
	s, _ := newServer(t, p, a.issue(t, since(30), "shop.example.com"))
	// Read and write for its owner, read for one more account and for the group.
	list := []byte{2, 0, 0, 0,
		1, 0, 6, 0, 0xff, 0xff, 0xff, 0xff, 2, 0, 4, 0, 33, 0, 0, 0, 4, 0, 4, 0, 0xff, 0xff, 0xff, 0xff,
		0x10, 0, 4, 0, 0xff, 0xff, 0xff, 0xff, 0x20, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}
	lists := true
	if err := syscall.Setxattr(s.at(theKey), accessList, list, 0); err != nil {
		if !errors.Is(err, syscall.ENOTSUP) {
			t.Fatal(err)
		}
		lists = false
	}
	group := os.Getgid()
	if os.Getuid() == 0 {
		group = 1234
	}
	if err := errors.Join(os.Chown(s.at(theKey), os.Getuid(), group), os.Chmod(s.at(theCertificate), 0o604)); err != nil {
		t.Fatal(err)
	}
	if lists { // each new file in this folder is open to one more account
		must(t, syscall.Setxattr(s.at("/etc/ssl"), "system.posix_acl_default", list, 0))
	}
	if got := s.put(t.Context(), request(a.issue(t, nil, "shop.example.com"))); got != handover.Shown {
		t.Fatal(got)
	}
	for name, mode := range map[string]fs.FileMode{theKey: 0o640, theCertificate: 0o604} {
		info, err := os.Stat(s.at(name))
		if err != nil || info.Mode() != mode {
			t.Errorf("%s has the rights %v", name, info.Mode())
		}
	}
	info, _ := os.Stat(s.at(theKey))
	if stat := info.Sys().(*syscall.Stat_t); int(stat.Gid) != group {
		t.Errorf("the key belongs to group %d", stat.Gid)
	}
	if lists {
		is := make([]byte, 100)
		n, err := syscall.Getxattr(s.at(theKey), accessList, is)
		if err != nil || !slices.Equal(is[:max(n, 0)], list) {
			t.Errorf("the access list is %v: %v", is[:max(n, 0)], err)
		}
		if n, err := syscall.Getxattr(s.at(theCertificate), accessList, nil); n > 0 || !errors.Is(err, syscall.ENODATA) {
			t.Errorf("the certificate has a list of %d bytes, which it did not have: %v", n, err)
		}
	}
}

func TestWhatIsNotPutAnywhere(t *testing.T) {
	a, other := newAuthorities(t), newAuthorities(t)
	good := a.issue(t, nil, "shop.example.com")
	with := func(chain [][]byte, key []byte) handover.Request { return request(issued{chain, key}) }
	key, _ := x509.MarshalPKCS8PrivateKey(a.below.key)
	place := func(name string) handover.Request {
		q := request(good)
		q.Place = name
		return q
	}
	for name, c := range map[string]struct {
		q    handover.Request
		want handover.Result
	}{
		"another place":            {place("other.example.com"), handover.NoPlace},
		"no place at all":          {place("../ssl/shop"), handover.NoPlace},
		"another name":             {request(a.issue(t, nil, "www.example.com")), handover.OtherNames},
		"one name of two missing":  {request(a.issue(t, nil, "shop.example.com")), handover.OtherNames},
		"over":                     {request(a.issue(t, func(c *x509.Certificate) { c.NotAfter = noon }, "shop.example.com", "b.example.com")), handover.NotNow},
		"not yet":                  {request(a.issue(t, func(c *x509.Certificate) { c.NotBefore = noon.Add(time.Second) }, "shop.example.com", "b.example.com")), handover.NotNow},
		"issued before":            {request(a.issue(t, since(31), "shop.example.com", "b.example.com")), handover.Older},
		"the key of another":       {with(good.chain, a.issue(t, nil, "shop.example.com").key), handover.Unfit},
		"no key":                   {with(good.chain, []byte("key")), handover.Unfit},
		"no certificate":           {with([][]byte{[]byte("certificate")}, good.key), handover.Unfit},
		"of another authority":     {with([][]byte{good.chain[0], other.below.certificate.Raw}, good.key), handover.Unfit},
		"in the wrong order":       {with([][]byte{good.chain[0], a.root.certificate.Raw, good.chain[1]}, good.key), handover.Unfit},
		"an authority":             {with([][]byte{a.below.certificate.Raw}, key), handover.Unfit},
		"signed by no authority":   {with([][]byte{good.chain[0], good.chain[0]}, good.key), handover.Unfit},
		"for visitors, no servers": {request(a.issue(t, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }, "shop.example.com", "b.example.com")), handover.Unfit},
	} {
		t.Run(name, func(t *testing.T) {
			p := kinds()["two files"]
			p.Names = []string{"b.example.com", "shop.example.com"}
			old := a.issue(t, since(30), "shop.example.com", "b.example.com")
			s, w := newServer(t, p, old)
			if got := s.put(t.Context(), c.q); got != c.want {
				t.Errorf("%s, not %s", got, c.want)
			}
			if same(t, s, holds(p, old)); w.told != nil {
				t.Errorf("the program was told %q", w.told)
			}
		})
	}
	// The end of a certificate says nothing of which is newer.
	p := kinds()["two files"]
	s, _ := newServer(t, p, a.issue(t, func(c *x509.Certificate) { c.NotBefore, c.NotAfter = noon.AddDate(0, -2, 0), noon.AddDate(0, 10, 0) }, "shop.example.com"))
	if got := s.put(t.Context(), request(good)); got != handover.Shown {
		t.Errorf("a certificate of 45 days in the place of one of a year: %s", got)
	}
	// Nor is one that the server made for itself a moment ago, or one that is over, better.
	own := a.issue(t, nil, "shop.example.com")
	itself := sign(t, nil, func(c *x509.Certificate) {
		c.DNSNames, c.NotBefore = []string{"shop.example.com"}, noon.Add(-time.Minute)
	})
	own.chain = [][]byte{itself.certificate.Raw}
	own.key, _ = x509.MarshalPKCS8PrivateKey(itself.key)
	over := a.issue(t, func(c *x509.Certificate) { c.NotBefore, c.NotAfter = noon.Add(-time.Minute), noon }, "shop.example.com")
	for name, there := range map[string]issued{"one it made for itself": own, "one that is over": over} {
		s, _ = newServer(t, p, there)
		if got := s.put(t.Context(), request(good)); got != handover.Shown {
			t.Errorf("in the place of %s: %s", name, got)
		}
	}
	// Its root may come with it.
	s, _ = newServer(t, p, a.issue(t, since(30), "shop.example.com"))
	if got := s.put(t.Context(), with(append(slices.Clone(good.chain), a.root.certificate.Raw), good.key)); got != handover.Shown {
		t.Errorf("a certificate with its root: %s", got)
	}
}

func TestTheFilesBeforeComeBack(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	isNew := func(is leafOf) bool { return is.Fingerprint == next.fingerprint() }
	always := func(leafOf) bool { return true }
	for kind, p := range kinds() {
		for name, c := range map[string]struct {
			change func(*web)
			unseen bool
			want   handover.Result
			told   []string
			shows  bool // the old one, in the end
		}{
			"not taken":                      {func(w *web) { w.refuses = isNew }, false, handover.Refused, []string{"reload", "reload"}, true},
			"not taken at a restart":         {func(w *web) { w.refuses, w.restarts = isNew, true }, false, handover.Silent, []string{"restart", "restart"}, true},
			"no answer any more":             {func(w *web) { w.dies = isNew }, false, handover.Silent, []string{"reload", "restart"}, true},
			"settings that are wrong anyway": {func(w *web) { w.refuses = always }, false, handover.Refused, []string{"reload", "reload"}, true},
			"it does not come back":          {func(w *web) { w.refuses, w.restarts = always, true }, false, handover.Down, []string{"restart", "restart"}, false},
			"nobody can look":                {func(w *web) { w.refuses = isNew }, true, handover.Refused, []string{"reload", "reload"}, true},
			"nobody can look, and it is out": {func(w *web) { w.refuses, w.restarts = always, true }, true, handover.Down, []string{"restart", "restart"}, false},
		} {
			t.Run(kind+", "+name, func(t *testing.T) {
				p := p
				if c.unseen {
					p.Look, p.As = "", ""
				}
				s, w := newServer(t, p, old)
				c.change(w)
				if got := s.put(t.Context(), request(next)); got != c.want || !slices.Equal(w.told, c.told) {
					t.Errorf("%s, and told the program %q", got, w.told)
				}
				if same(t, s, holds(p, old)); (w.shows == old.fingerprint()) != c.shows {
					t.Errorf("the program shows %q", w.shows)
				}
				// Once it takes the new one, it gets it.
				w.refuses, w.dies, w.stopped = nil, nil, false
				if got := s.put(t.Context(), request(next)); got != handover.Shown && got != handover.Placed {
					t.Errorf("%s when the program was mended", got)
				}
				same(t, s, holds(p, next), hidden(p, "previous", old))
			})
		}
	}
}

func TestInPlaceAndNotInUse(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	for kind, p := range kinds() {
		for name, c := range map[string]struct {
			change func(*web)
			want   handover.Result
			told   []string
		}{
			"it reads other files":        {func(w *web) { w.elsewhere = old.fingerprint() }, handover.Unseen, []string{"reload"}},
			"it never answered":           {func(w *web) { w.shows, w.dies = "", func(leafOf) bool { return true } }, handover.Unseen, []string{"reload"}},
			"it does not run":             {func(w *web) { w.shows, w.stopped = "", true }, handover.Stopped, nil},
			"the server does not know it": {func(w *web) { w.shows, w.stopped, w.unknown = "", true, true }, handover.Stopped, nil},
		} {
			t.Run(kind+", "+name, func(t *testing.T) {
				s, w := newServer(t, p, old)
				c.change(w)
				if got := s.put(t.Context(), request(next)); got != c.want || !slices.Equal(w.told, c.told) {
					t.Errorf("%s, and told the program %q", got, w.told)
				}
				same(t, s, holds(p, next), hidden(p, "previous", old))
				w.elsewhere, w.dies, w.stopped, w.unknown = "", nil, false, false
				if got := s.put(t.Context(), request(next)); got != handover.Shown {
					t.Errorf("%s once it is mended", got)
				}
				same(t, s, holds(p, next), hidden(p, "previous", old))
			})
		}
	}
}

// Apache can be told of another file for the certificates that lead to the root, and
// sends the old ones of that file with the new certificate.
func TestAnotherFileForWhatLeadsToTheRoot(t *testing.T) {
	a, b := newAuthorities(t), newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), b.issue(t, nil, "shop.example.com")
	ended := a.issue(t, func(c *x509.Certificate) { c.NotBefore, c.NotAfter = noon.AddDate(0, 0, -90), noon.AddDate(0, 0, -1) }, "shop.example.com")
	for kind, p := range kinds() {
		for name, restarts := range map[string]bool{"": false, ", restarted": true} {
			t.Run(kind+name, func(t *testing.T) {
				do := map[bool]string{true: "restart", false: "reload"}[restarts]
				s, w := newServer(t, p, old)
				w.chain, w.restarts = old.below(), restarts
				if got := s.put(t.Context(), request(next)); got != handover.Alone || w.shows != old.fingerprint() || !slices.Equal(w.told, []string{do, do}) {
					t.Errorf("%s, and told the program %q", got, w.told)
				}
				same(t, s, holds(p, old))
				w.chain = nil // the line is out of the settings
				if got := s.put(t.Context(), request(next)); got != handover.Shown {
					t.Errorf("%s once it is mended", got)
				}
				same(t, s, holds(p, next), hidden(p, "previous", old))

				// One that ended is no better.
				s, w = newServer(t, p, ended)
				w.chain, w.restarts = ended.below(), restarts
				for _, told := range [][]string{{do}, map[bool][]string{true: nil, false: {do}}[restarts]} {
					w.told = nil
					if got := s.put(t.Context(), request(next)); got != handover.Alone || w.shows != next.fingerprint() || !slices.Equal(w.told, told) {
						t.Errorf("%s in the place of one that ended, and told the program %q", got, w.told)
					}
					same(t, s, holds(p, next), hidden(p, "previous", ended))
				}
				w.chain = nil
				if got := s.put(t.Context(), request(next)); got != handover.Shown {
					t.Errorf("%s once that is mended", got)
				}
			})
		}
	}
	for kind, p := range kinds() {
		// A program that never sends them is no worse with a new one.
		for _, restarts := range []bool{false, true} {
			s, w := newServer(t, p, old)
			w.chain, w.restarts = []string{}, restarts
			for _, told := range []int{1, 0} {
				w.told = nil
				if got := s.put(t.Context(), request(next)); got != handover.Shown || len(w.told) != told {
					t.Errorf("%s, never with them: %s, and told the program %q", kind, got, w.told)
				}
				same(t, s, holds(p, next), hidden(p, "previous", old))
			}
		}
		// One that sent them, and now does not, is.
		s, w := newServer(t, p, old)
		w.dies = func(is leafOf) bool {
			if w.chain = nil; is.Fingerprint == next.fingerprint() {
				w.chain = []string{}
			}
			return false
		}
		if got := s.put(t.Context(), request(next)); got != handover.Alone || w.shows != old.fingerprint() {
			t.Errorf("%s, no more with them: %s, and it shows %s", kind, got, w.shows)
		}
		same(t, s, holds(p, old))
		// One whose file held none before was no better.
		alone := issued{old.chain[:1], old.key}
		s, w = newServer(t, p, alone)
		w.chain = []string{}
		if got := s.put(t.Context(), request(next)); got != handover.Alone || w.shows != next.fingerprint() || len(w.told) != 1 {
			t.Errorf("%s, alone before: %s, and told the program %q", kind, got, w.told)
		}
		same(t, s, holds(p, next), hidden(p, "previous", alone))
		// One that showed nothing before has nothing to go back to.
		s, w = newServer(t, p, old)
		w.shows, w.chain = "", old.below()
		if got := s.put(t.Context(), request(next)); got != handover.Alone || w.shows != next.fingerprint() {
			t.Errorf("%s, silent before: %s, and it shows %s", kind, got, w.shows)
		}
		same(t, s, holds(p, next), hidden(p, "previous", old))
	}
	// What a person has there without them is theirs.
	p := kinds()["two files"]
	s, w := newServer(t, p, next)
	write(t, s, p.Certificate, issued{chain: next.chain[:1]}.certificate(), 0o644)
	w.with = nil
	if got := s.put(t.Context(), request(next)); got != handover.Shown || w.told != nil {
		t.Errorf("%s where the file never had them, and told the program %q", got, w.told)
	}
	long := authorities{b.root, authority(t, &b.below, "Further below")}.issue(t, nil, "shop.example.com")
	long.chain = append(long.chain, b.below.certificate.Raw)
	s, w = newServer(t, p, long)
	write(t, s, p.Certificate, issued{chain: long.chain[:2]}.certificate(), 0o644)
	w.with = long.below()[:1]
	if got := s.put(t.Context(), request(long)); got != handover.Shown || w.told != nil {
		t.Errorf("%s where the file has one of two, and told the program %q", got, w.told)
	}
	// Some programs leave the root out, which nobody needs.
	s, w = newServer(t, p, next)
	write(t, s, p.Certificate, issued{chain: append(slices.Clone(next.chain), b.root.certificate.Raw)}.certificate(), 0o644)
	w.with = next.below()
	if got := s.put(t.Context(), request(next)); got != handover.Shown || w.told != nil {
		t.Errorf("%s without the root, and told the program %q", got, w.told)
	}
}

// off is a server that was switched off.
type off struct{}

// putUntil puts next in its place on a server that is switched off at the step called
// after, counted from 1. It says whether it was.
func putUntil(t *testing.T, s *Server, next issued, after int) (switchedOff bool) {
	steps := 0
	s.cut = func() {
		if steps++; steps == after {
			panic(off{})
		}
	}
	defer func() {
		s.cut = func() {}
		if r := recover(); r != nil {
			if _, ok := r.(off); !ok {
				panic(r)
			}
			switchedOff = true
		}
	}()
	s.put(t.Context(), request(next))
	return false
}

func TestAServerThatIsSwitchedOffAnywhere(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	isNew := func(is leafOf) bool { return is.Fingerprint == next.fingerprint() }
	for kind, p := range kinds() {
		for name, refuses := range map[string]func(leafOf) bool{"taken": nil, "not taken": isNew} {
			for again, later := range map[string]func(leafOf) bool{"then taken": nil, "then not": isNew} {
				t.Run(kind+", "+name+", "+again, func(t *testing.T) {
					offs := 0
					for after := 1; ; after++ {
						s, w := newServer(t, p, old)
						w.refuses = refuses
						if !putUntil(t, s, next, after) {
							break
						}
						offs++
						begun := false // one of the new files is in its place
						for name, content := range holds(p, old) {
							data, err := os.ReadFile(s.at(name))
							must(t, err)
							begun = begun || string(data) != content
						}
						kept := hidden(p, "before", old) // for as long as no program was seen to take the new ones
						for name := range kept {
							_, err := os.Lstat(s.at(name))
							begun = begun && err != nil
						}
						// The server starts: what was begun is finished or taken back before any
						// program runs.
						if err := s.Finish(); err != nil {
							t.Fatalf("step %d: %v", after, err)
						}
						is, err := s.current(p)
						if err != nil || is.Fingerprint != old.fingerprint() && is.Fingerprint != next.fingerprint() {
							t.Fatalf("step %d: %v", after, err)
						}
						if refuses != nil && isNew(is) {
							t.Errorf("step %d: the new one is there, which no program took", after)
						}
						if begun && !isNew(is) {
							t.Errorf("step %d: the one that was taken is gone", after)
						}
						for name := range tree(t, s) {
							if strings.HasSuffix(name, "-new") {
								t.Errorf("step %d left %s", after, name)
							}
						}
						// The program starts with what is there. Rootwell asks again.
						w.told, w.shows, w.refuses = nil, is.Fingerprint, later
						if later != nil && isNew(is) {
							w.shows, w.stopped = "", true
						}
						want, files := handover.Shown, []map[string]string{holds(p, next), hidden(p, "previous", old)}
						if later != nil && !w.stopped {
							want, files = handover.Refused, []map[string]string{holds(p, old)}
						} else if w.stopped {
							want = handover.Stopped
						}
						if got := s.put(t.Context(), request(next)); got != want {
							t.Errorf("step %d: %s, not %s", after, got, want)
						}
						same(t, s, files...)
					}
					if offs < 5 {
						t.Errorf("only %d steps were tried", offs)
					}
				})
			}
		}
	}
}

// What a server that was switched off cannot leave, somebody at its files can.
func TestWhatIsHalfThereIsMadeWhole(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	p := kinds()["two files"]
	const cert, key = "/etc/ssl/.shop.crt.rootwell-", "/etc/ssl/keys/.shop.key.rootwell-"
	for name, c := range map[string]struct {
		certificate, key string
		beside           map[string]string
		want             []map[string]string
	}{
		"the new certificate is lost": {old.certificate(), next.private(), map[string]string{key + "before": old.private()}, []map[string]string{holds(p, old)}},
		"one of two is kept as previous": {next.certificate(), next.private(), map[string]string{cert + "previous": old.certificate(), key + "before": old.private()},
			[]map[string]string{holds(p, next), hidden(p, "previous", old)}},
	} {
		s, _ := newServer(t, p, old)
		write(t, s, theCertificate, c.certificate, 0o644)
		write(t, s, theKey, c.key, 0o600)
		for name, content := range c.beside {
			write(t, s, name, content, 0o600)
		}
		files, close, err := s.open(p)
		must(t, err)
		if _, untried, err := s.mend(files); err != nil || untried {
			t.Errorf("%s: %v, and can go back: %v", name, err, untried)
		}
		close()
		same(t, s, c.want...)
	}
}

// One place that cannot be used keeps no other from being finished, and is told of.
func TestEveryPlaceIsFinished(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	p := kinds()["two files"]
	s, _ := newServer(t, p, old)
	write(t, s, Places+"/a.json", place{Names: []string{"a.example.com"}, Certificate: "/etc/a/a.pem"}.written(), 0o644)
	write(t, s, theKey, next.private(), 0o600)
	write(t, s, "/etc/ssl/.shop.crt.rootwell-new", next.certificate(), 0o644)
	if err := s.Finish(); err == nil || !strings.HasPrefix(err.Error(), "a: ") {
		t.Errorf("the one without its files: %v", err)
	}
	same(t, s, holds(p, next))
	must(t, os.RemoveAll(s.at(Places)))
	if err := s.Finish(); err != nil {
		t.Errorf("a server without places: %v", err)
	}
}

// A certificate that was put in place just before this program was ended was not seen to
// be taken. When it is not, the one before comes back.
func TestOneThatWasNeverTriedCanStillGoBack(t *testing.T) {
	a := newAuthorities(t)
	old, next, theirs := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com"), a.issue(t, since(3), "shop.example.com")
	for kind, p := range kinds() {
		untried := func(t *testing.T) (*Server, *web) {
			for after := 1; ; after++ {
				s, w := newServer(t, p, old)
				if !putUntil(t, s, next, after) {
					t.Fatal("no step leaves the new one untried")
				}
				if is, err := s.current(p); err == nil && is.Fingerprint == next.fingerprint() && w.told == nil {
					return s, w
				}
			}
		}
		t.Run(kind+", not taken", func(t *testing.T) {
			s, w := untried(t)
			same(t, s, holds(p, next), hidden(p, "before", old))
			w.refuses = func(is leafOf) bool { return is.Fingerprint == next.fingerprint() }
			if got := s.put(t.Context(), request(next)); got != handover.Refused {
				t.Error(got)
			}
			same(t, s, holds(p, old))
		})
		t.Run(kind+", another one meanwhile", func(t *testing.T) {
			s, w := untried(t)
			for name, content := range holds(p, theirs) {
				write(t, s, name, content, 0o600)
			}
			w.refuses = func(is leafOf) bool { return is.Fingerprint == next.fingerprint() }
			if got := s.put(t.Context(), request(next)); got != handover.Refused {
				t.Error(got)
			}
			// What a person put there comes back, and not the one before that.
			same(t, s, holds(p, theirs), hidden(p, "previous", old))
		})
	}
}

func TestFilesThatAreNotSafeAreLeftAlone(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	p := kinds()["two files"]
	locked := "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"
	// What a person reads of it. The others hold no certificate with its key.
	reasons := map[string]error{"no certificate": fs.ErrNotExist, "no folder": fs.ErrNotExist, "a locked key": errLocked, "two keys": errMore, "something more in it": errMore,
		"a key beside it": errMore, "all of it in one": errMore, "a certificate with it": errMore, "anybody may write it": errUnsafe, "anybody may put one": errUnsafe,
		"a group may put one": errUnsafe, "a link": errLinks, "a link on the way": errLinks}
	for name, change := range map[string]func(t *testing.T, s *Server){
		"all of it in one": func(t *testing.T, s *Server) {
			write(t, s, theCertificate, old.certificate()+old.private(), 0o644)
			write(t, s, theKey, "# it is with the certificate\n", 0o600)
		},
		"no certificate":     func(t *testing.T, s *Server) { must(t, os.Remove(s.at(theCertificate))) },
		"no folder":          func(t *testing.T, s *Server) { must(t, os.RemoveAll(s.at("/etc/ssl/keys"))) },
		"an empty file":      func(t *testing.T, s *Server) { write(t, s, theCertificate, "", 0o644) },
		"the key of another": func(t *testing.T, s *Server) { write(t, s, theKey, next.private(), 0o600) },
		"a locked key":       func(t *testing.T, s *Server) { write(t, s, theKey, locked, 0o600) },
		"two keys":           func(t *testing.T, s *Server) { write(t, s, theKey, old.private()+old.private(), 0o600) },
		"half a file": func(t *testing.T, s *Server) {
			write(t, s, theKey, old.private()+"-----BEGIN PRIVATE KEY-----\n", 0o600)
		},
		"something more in it": func(t *testing.T, s *Server) {
			write(t, s, theCertificate, old.certificate()+"-----BEGIN DH PARAMETERS-----\nAAAA\n-----END DH PARAMETERS-----\n", 0o644)
		},
		"a key beside it":          func(t *testing.T, s *Server) { write(t, s, theCertificate, old.certificate()+old.private(), 0o644) },
		"a certificate with it":    func(t *testing.T, s *Server) { write(t, s, theKey, old.private()+old.certificate(), 0o644) },
		"anybody may write it":     func(t *testing.T, s *Server) { must(t, os.Chmod(s.at(theKey), 0o602)) },
		"anybody may put one":      func(t *testing.T, s *Server) { must(t, os.Chmod(s.at("/etc/ssl/keys"), 0o777)) },
		"a group may put one":      func(t *testing.T, s *Server) { must(t, os.Chmod(s.at("/etc/ssl"), 0o775)) },
		"a folder where a file is": func(t *testing.T, s *Server) { must(t, os.Remove(s.at(theKey)), os.Mkdir(s.at(theKey), 0o755)) },
		"a link": func(t *testing.T, s *Server) {
			must(t, os.Rename(s.at(theCertificate), s.at("/etc/ssl/cert1.pem")), os.Symlink("cert1.pem", s.at(theCertificate)))
		},
		"a link on the way": func(t *testing.T, s *Server) {
			must(t, os.Rename(s.at("/etc/ssl/keys"), s.at("/etc/keys")), os.Symlink("../keys", s.at("/etc/ssl/keys")))
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, w := newServer(t, p, old)
			change(t, s)
			before := tree(t, s)
			want := reasons[name]
			if want == nil {
				want = errNoPair
			}
			if _, err := s.current(p); !errors.Is(err, want) {
				t.Errorf("it is said that %v", err)
			}
			if got := s.put(t.Context(), request(next)); got != handover.NoFiles {
				t.Error(got)
			}
			if same(t, s, before); w.told != nil {
				t.Errorf("the program was told %q", w.told)
			}
		})
	}
	// Nobody writes into a pipe, and nobody waits for that.
	s, _ := newServer(t, p, old)
	must(t, os.Remove(s.at(theKey)), syscall.Mkfifo(s.at(theKey), 0o600))
	got := make(chan handover.Result, 1)
	go func() { got <- s.put(context.Background(), request(next)) }()
	select {
	case got := <-got:
		if got != handover.NoFiles {
			t.Errorf("a pipe: %s", got)
		}
	case <-time.After(10 * time.Second):
		t.Error("it waits for a pipe")
	}
	// Somebody else's folder.
	if os.Getuid() == 0 {
		s, _ := newServer(t, p, old)
		must(t, os.Chown(s.at("/etc/ssl"), 33, 33))
		if got := s.put(t.Context(), request(next)); got != handover.NoFiles {
			t.Errorf("a folder of another account: %s", got)
		}
	}
	// What usual files hold beside the certificate and the key is no hindrance.
	curve := "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"
	block, _ := pem.Decode([]byte(old.private()))
	key, _ := x509.ParsePKCS8PrivateKey(block.Bytes)
	s, _ = newServer(t, p, old)
	sec1, err := x509.MarshalPKCS8PrivateKey(key)
	must(t, err)
	write(t, s, theKey, "Bag Attributes\n"+curve+string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: sec1})), 0o600)
	write(t, s, theCertificate, "# the certificate of the shop\n"+old.certificate(), 0o644)
	if got := s.put(t.Context(), request(next)); got != handover.Shown {
		t.Errorf("files with notes in them: %s", got)
	}
}

func must(t *testing.T, all ...error) {
	t.Helper()
	if err := errors.Join(all...); err != nil {
		t.Fatal(err)
	}
}

func TestADiskThatTakesNothing(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	for kind, p := range kinds() {
		for _, name := range p.files() {
			for _, which := range []string{"new", "before"} {
				t.Run(kind+", "+filepath.Base(name)+", "+which, func(t *testing.T) {
					s, w := newServer(t, p, old)
					// A folder with something in it is in the way of the file.
					in := filepath.Join(filepath.Dir(name), "."+filepath.Base(name)+".rootwell-"+which)
					write(t, s, in+"/thing", "", 0o600)
					got := s.put(t.Context(), request(next))
					if got != handover.NotWritten && got != handover.NoFiles {
						t.Error(got)
					}
					must(t, os.RemoveAll(s.at(in)))
					if w.told != nil || !strings.HasPrefix(fmt.Sprint(s.log), "shop.example.com: ") {
						t.Errorf("the program was told %q, and the journal says %q", w.told, s.log)
					}
					if is, err := s.current(p); err != nil || is.Fingerprint != old.fingerprint() {
						t.Errorf("the files are not those before: %v", err)
					}
					if got := s.put(t.Context(), request(next)); got != handover.Shown {
						t.Errorf("%s once it takes them", got)
					}
					same(t, s, holds(p, next), hidden(p, "previous", old))
				})
			}
		}
	}
}

// The files before are to be kept as the previous ones, and something is in the way.
func TestTheFilesBeforeCannotBeKept(t *testing.T) {
	a := newAuthorities(t)
	old, theirs, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, since(9), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	for kind, p := range kinds() {
		for name, there := range map[string]issued{"ours is there": old, "another one was never seen in use": theirs} {
			s, w := newServer(t, p, there)
			want := next
			if there.fingerprint() == theirs.fingerprint() {
				want = theirs
				for name, content := range hidden(p, "before", old) {
					write(t, s, name, content, 0o600)
				}
			}
			for in := range hidden(p, "previous", old) {
				write(t, s, in+"/thing", "", 0o600)
			}
			if got := s.put(t.Context(), request(next)); got != handover.NotWritten || !strings.Contains(fmt.Sprint(s.log), ": rename") || (w.told != nil) != (want.fingerprint() == next.fingerprint()) {
				t.Errorf("%s, %s: %s, told %q, and the journal says %q", kind, name, got, w.told, s.log)
			}
			if is, err := s.current(p); err != nil || is.Fingerprint != want.fingerprint() {
				t.Errorf("%s, %s: %v, %v", kind, name, is.Fingerprint, err)
			}
			for in := range hidden(p, "previous", old) {
				must(t, os.RemoveAll(s.at(in)))
			}
			if got := s.put(t.Context(), request(next)); got != handover.Shown {
				t.Errorf("%s, %s: %s once nothing is in the way", kind, name, got)
			}
			same(t, s, holds(p, next), hidden(p, "previous", there))
		}
	}
}

// Whatever fails while the files are replaced, they are a certificate and its own key.
func TestANewFileThatIsLostOnTheWay(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	for kind, p := range kinds() {
		for _, name := range p.files() {
			lost, whole := 0, false
			for step := 1; !whole; step++ {
				s, w := newServer(t, p, old)
				steps, gone := 0, false
				s.cut = func() {
					if steps++; steps == step {
						gone = os.Remove(s.at(filepath.Join(filepath.Dir(name), "."+filepath.Base(name)+".rootwell-new"))) == nil
					}
				}
				got := s.put(t.Context(), request(next))
				switch whole = steps < step; {
				case got == handover.NotWritten && gone:
					lost++
					if same(t, s, holds(p, old)); w.told != nil {
						t.Errorf("%s, %s, step %d: the program was told %q", kind, name, step, w.told)
					}
				case got == handover.Shown && !gone:
					same(t, s, holds(p, next), hidden(p, "previous", old))
				default:
					t.Errorf("%s, %s, step %d: %s, and it was lost: %v", kind, name, step, got, gone)
				}
			}
			if lost < 3 {
				t.Errorf("%s, %s: lost at %d steps only", kind, name, lost)
			}
		}
	}
}

func TestOneRequestAtATime(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	p := kinds()["two files"]
	s, _ := newServer(t, p, old)
	// Whoever can read a file or a folder can hold it. Nobody but root can hold these up.
	for _, name := range []string{Places, Places + "/shop.example.com.json", "/etc/ssl/shop.crt"} {
		held, err := os.Open(s.at(name))
		must(t, err, syscall.Flock(int(held.Fd()), syscall.LOCK_EX))
		defer held.Close()
	}
	free, err := s.lock(t.Context())
	must(t, err)
	free()
	if info, err := os.Lstat(s.at(Places + "/" + lockFile)); err != nil || info.Mode() != 0o600 {
		t.Errorf("others may open the file that is held: %v, %v", info, err)
	}
	free, err = s.lock(t.Context())
	must(t, err)
	if got := s.put(t.Context(), request(next)); got != handover.Busy {
		t.Errorf("%s while another is at work", got)
	}
	same(t, s, holds(p, old))
	s.waits.lock = time.Minute
	time.AfterFunc(20*time.Millisecond, free)
	if got := s.put(t.Context(), request(next)); got != handover.Shown {
		t.Errorf("%s after another ended", got)
	}
}

func TestPlacesThatRootDidNotMakeAreNone(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	p := kinds()["two files"]
	p.Names = []string{"shop.example.com"}
	file := Places + "/shop.example.com.json"
	for name, change := range map[string]func(t *testing.T, s *Server){
		"anybody may change it": func(t *testing.T, s *Server) { must(t, os.Chmod(s.at(file), 0o646)) },
		"a group may change it": func(t *testing.T, s *Server) { must(t, os.Chmod(s.at(file), 0o664)) },
		"anybody may add one":   func(t *testing.T, s *Server) { must(t, os.Chmod(s.at(Places), 0o777)) },
		"it is gone":            func(t *testing.T, s *Server) { must(t, os.Remove(s.at(file))) },
		"there is no folder":    func(t *testing.T, s *Server) { must(t, os.RemoveAll(s.at(Places))) },
		"it is a link": func(t *testing.T, s *Server) {
			must(t, os.Rename(s.at(file), s.at("/etc/p.json")), os.Symlink(s.at("/etc/p.json"), s.at(file)))
		},
		"it is too long": func(t *testing.T, s *Server) { write(t, s, file, p.written()+strings.Repeat(" ", maxPlaceFile), 0o644) },
		"it says something else": func(t *testing.T, s *Server) {
			write(t, s, file, strings.Replace(p.written(), "{", `{"run": "rm", `, 1), 0o644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, w := newServer(t, p, old)
			change(t, s)
			if got := s.put(t.Context(), request(next)); got != handover.NoPlace || w.told != nil {
				t.Errorf("%s, and told the program %q", got, w.told)
			}
			if said := s.log.(*strings.Builder).String(); !strings.HasPrefix(said, "shop.example.com: ") {
				t.Errorf("the one who looks after the server reads %q", said)
			}
			is, err := s.current(p)
			if err != nil || is.Fingerprint != old.fingerprint() {
				t.Error("the files changed")
			}
			if listed := s.list(); len(listed.Places) != 0 {
				t.Errorf("it is listed: %v", listed)
			}
		})
	}
	s, _ := newServer(t, p, old)
	write(t, s, file, p.written()+"\n", 0o644)
	if listed := s.list(); len(listed.Places) != 1 {
		t.Errorf("a good one is not listed: %v", listed)
	}
	// No more than an answer can hold.
	for i := range handover.MaxPlaces + 1 {
		write(t, s, fmt.Sprintf("%s/a%d.json", Places, i), p.written(), 0o644)
	}
	if all, damaged, err := s.places(); err != nil || len(all) != handover.MaxPlaces || len(damaged) != 2 {
		t.Errorf("%d places, %q left out, %v", len(all), damaged, err)
	}
	if os.Getuid() == 0 {
		must(t, os.Chown(s.at(file), 33, 33))
		if got := s.put(t.Context(), request(next)); got != handover.NoPlace {
			t.Errorf("a file of another account: %s", got)
		}
	}
}

func TestWhatIsListed(t *testing.T) {
	a := newAuthorities(t)
	old := a.issue(t, since(30), "shop.example.com")
	p := kinds()["two files"]
	s, w := newServer(t, p, old)
	mail := place{Names: []string{"mail.example.com"}, Certificate: "/etc/mail/mail.pem", Container: "mail"}
	write(t, s, Places+"/mail.json", mail.written(), 0o644)
	write(t, s, Places+"/broken.json", "{}", 0o644)
	write(t, s, Places+"/notes.txt", "", 0o644)
	want := []handover.Place{
		{Name: "mail", Names: mail.Names, Files: []string{"/etc/mail/mail.pem"}, Program: "container mail"},
		{Name: "shop.example.com", Names: []string{"shop.example.com"}, Files: []string{theCertificate, theKey}, Program: "nginx", Looks: true,
			Certificate: old.fingerprint(), Ends: noon.Add(45 * 24 * time.Hour)},
	}
	got := s.list()
	if got.Result != handover.Listed || fmt.Sprint(got.Places) != fmt.Sprint(want) || w.told != nil {
		t.Errorf("%v\nnot %v", got.Places, want)
	}
	var said strings.Builder
	if err := s.List(t.Context(), &said); err == nil || !strings.Contains(err.Error(), "these in /etc/rootwell/delivery cannot be used: broken. ") ||
		!strings.Contains(err.Error(), "sudo /usr/local/sbin/rootwell-deliver repair") {
		t.Errorf("the one that is broken, and systemd that knows nothing: %v", err)
	}
	if want := "mail\n  its files cannot be used: it is not there\n  /etc/mail/mail.pem\n  read by container mail\n" +
		"shop.example.com\n  a certificate until 14 February 2027\n  /etc/ssl/shop.crt and /etc/ssl/keys/shop.key\n  read by nginx\n"; said.String() != want {
		t.Errorf("it says\n%s", said.String())
	}
}

// A server that was switched off before any program took the new certificate starts with
// the one it had, as long as that is valid.
func TestWhatNobodyTookGoesBackAtTheStart(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	ended := a.issue(t, func(c *x509.Certificate) { c.NotBefore, c.NotAfter = noon.AddDate(0, 0, -90), noon.AddDate(0, 0, -1) }, "shop.example.com")
	for kind, p := range kinds() {
		for name, c := range map[string]struct {
			before issued
			want   []map[string]string
		}{"valid": {old, []map[string]string{holds(p, old)}}, "ended": {ended, []map[string]string{holds(p, next), hidden(p, "before", ended)}}} {
			s, w := newServer(t, p, c.before)
			for name, content := range hidden(p, "before", c.before) {
				write(t, s, name, content, 0o600)
			}
			for name, content := range holds(p, next) {
				write(t, s, name, content, 0o600)
			}
			must(t, s.Finish())
			same(t, s, c.want...)
			must(t, s.Finish()) // switched off once more
			same(t, s, c.want...)
			w.shows = ""
			if got := s.put(t.Context(), request(next)); got != handover.Shown {
				t.Errorf("%s, %s: %s", kind, name, got)
			}
			same(t, s, holds(p, next), hidden(p, "previous", c.before))
		}
	}
}

// What somebody else put there is theirs, until a person says otherwise.
func TestWhatRootwellDidNotPutThereStays(t *testing.T) {
	a := newAuthorities(t)
	old, theirs, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, since(9), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	for kind, p := range kinds() {
		for name, c := range map[string]struct {
			there issued
			was   []string
			want  handover.Result
		}{
			"theirs":                       {theirs, []string{old.fingerprint()}, handover.Changed},
			"ours":                         {old, []string{next.fingerprint(), old.fingerprint()}, handover.Shown},
			"the new one":                  {next, []string{old.fingerprint()}, handover.Shown},
			"a person wants it replaced":   {theirs, nil, handover.Shown},
			"theirs, and older than it is": {a.issue(t, func(c *x509.Certificate) { c.NotAfter = noon }, "shop.example.com"), []string{old.fingerprint()}, handover.Changed},
		} {
			s, w := newServer(t, p, c.there)
			before := tree(t, s)
			q := request(next)
			q.Was = c.was
			if got := s.put(t.Context(), q); got != c.want {
				t.Errorf("%s, %s: %s", kind, name, got)
			}
			if c.want == handover.Changed {
				if same(t, s, before); w.told != nil {
					t.Errorf("%s, %s: the program was told %q", kind, name, w.told)
				}
			}
		}
	}
}

// A web server and a mail server may read the same files.
func TestEveryProgramThatReadsTheFilesIsTold(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	refused := errors.New("exit status 1")
	all := []string{"postfix.service", "docker:cache", "dovecot.service"}
	for kind, p := range kinds() {
		p.Also = all
		for name, c := range map[string]struct {
			change func(*web)
			others map[string]error
			want   handover.Result
			heard  []string
			then   handover.Result
		}{
			"all take it":             {func(*web) {}, nil, handover.Shown, all, handover.Shown},
			"one does not":            {func(*web) {}, map[string]error{all[0]: refused}, handover.Partly, all, handover.Shown},
			"one in a container":      {func(*web) {}, map[string]error{all[1]: refused}, handover.Partly, all, handover.Shown},
			"one does not run":        {func(*web) {}, map[string]error{all[0]: errOut}, handover.Shown, all[1:], handover.Shown},
			"one takes long":          {func(w *web) { w.s.waits.tell = 20 * time.Millisecond }, map[string]error{all[2]: errLong}, handover.Shown, all, handover.Shown},
			"the first refuses it":    {func(w *web) { w.refuses = func(is leafOf) bool { return is.Fingerprint == next.fingerprint() } }, nil, handover.Refused, nil, handover.Shown},
			"the first does not run":  {func(w *web) { w.shows, w.stopped = "", true }, nil, handover.Stopped, all, handover.Shown},
			"the first has it unseen": {func(w *web) { w.elsewhere = old.fingerprint() }, map[string]error{all[2]: refused}, handover.Unseen, all, handover.Shown},
		} {
			t.Run(kind+", "+name, func(t *testing.T) {
				s, w := newServer(t, p, old)
				w.others = map[string]error{all[0]: nil, all[1]: nil, all[2]: nil}
				for who, says := range c.others {
					w.others[who] = says
				}
				c.change(w)
				if got := s.put(t.Context(), request(next)); got != c.want || !slices.Equal(w.heard, c.heard) {
					t.Errorf("%s, and told %q", got, w.heard)
				}
				if said := fmt.Sprint(s.log); slices.ContainsFunc(slices.Collect(maps.Values(c.others)), func(err error) bool { return err == refused }) != strings.Contains(said, "shop.example.com: exit status 1\n") && name != "the first refuses it" {
					t.Errorf("the journal says %q", said)
				}
				w.others, w.elsewhere, w.refuses, w.stopped = map[string]error{all[0]: nil, all[1]: nil, all[2]: nil}, "", nil, false
				if got := s.put(t.Context(), request(next)); got != c.then {
					t.Errorf("%s once it is mended", got)
				}
				// A person who has it put there once more has all of them told once more, and
				// nobody is told of what is there already when it is not seen.
				if w.heard = nil; s.put(t.Context(), request(next)) != handover.Shown || !slices.Equal(w.heard, all) {
					t.Errorf("told %q when it is put there again", w.heard)
				}
				w.heard, w.elsewhere = nil, old.fingerprint()
				if got := s.put(t.Context(), request(next)); got != handover.Unseen || w.heard != nil {
					t.Errorf("%s, and told %q", got, w.heard)
				}
			})
		}
		unwatched := p
		unwatched.Look, unwatched.As = "", ""
		if s, w := newServer(t, unwatched, old); true {
			w.others = map[string]error{all[0]: nil, all[1]: nil, all[2]: nil}
			for _, want := range []handover.Result{handover.Placed, handover.Partly, handover.Placed} {
				if want == handover.Partly {
					w.others[all[0]] = refused
				} else {
					w.others[all[0]] = nil
				}
				if got := s.put(t.Context(), request(next)); got != want || !slices.Equal(w.heard, all) {
					t.Errorf("%s, and told %q", got, w.heard)
				}
				w.heard = nil
			}
			w.p.Also = nil
			for i := range maxPrograms - 1 {
				w.p.Also = append(w.p.Also, strings.Repeat("a", 120)+string(rune('a'+i))+".service")
			}
			write(t, s, Places+"/shop.example.com.json", w.p.written(), 0o644)
			if listed := s.list(); len(listed.Places) != 1 || listed.Places[0].Program != "nginx" {
				t.Errorf("names too long for a page are listed as %v", listed.Places)
			}
		}
		// It may be another one that shows the website.
		s, w := newServer(t, p, old)
		w.others = map[string]error{all[0]: nil, all[1]: nil, all[2]: nil}
		w.elsewhere = old.fingerprint()
		said := s.run
		s.run = func(ctx context.Context, program string, args ...string) (string, error) {
			if slices.Equal(args, []string{"reload", "--", all[0]}) {
				w.elsewhere = ""
			}
			return said(ctx, program, args...)
		}
		if got := s.put(t.Context(), request(next)); got != handover.Shown {
			t.Errorf("%s, shown by another one: %s", kind, got)
		}
		if listed := s.list(); len(listed.Places) != 1 || listed.Places[0].Program != "nginx, postfix, container cache and dovecot" {
			t.Errorf("it is listed as %v", listed.Places)
		}
	}
}

// A program the server can say nothing of is not started anew for it, and the
// certificate before comes back.
func TestAProgramNobodyCanSayAnythingOf(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	for kind, p := range kinds() {
		s, w := newServer(t, p, old)
		said := s.run
		s.run = func(ctx context.Context, program string, args ...string) (string, error) {
			if args[0] == "show" {
				return "", errors.New("nobody answers")
			}
			return said(ctx, program, args...)
		}
		if got := s.put(t.Context(), request(next)); got != handover.Refused || w.told != nil || strings.Count(fmt.Sprint(s.log), "shop.example.com: nobody answers\n") != 3 {
			t.Errorf("%s: %s, told %q, and the journal says %q", kind, got, w.told, s.log)
		}
		same(t, s, holds(p, old))
	}
}

// One that takes longer to start than there is time for is looked at. Where that cannot
// be done, nobody knows, and the certificate before comes back.
func TestAProgramThatTakesLong(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	for kind, p := range kinds() {
		for name, want := range map[string]handover.Result{"seen": handover.Shown, "not seen": handover.Silent, "unwatched": handover.Silent} {
			p := p
			if name == "unwatched" {
				p.Look, p.As = "", ""
			}
			s, w := newServer(t, p, old)
			s.waits.tell, w.restarts = 20*time.Millisecond, true
			said, times := s.run, 0
			s.run = func(ctx context.Context, program string, args ...string) (string, error) {
				out, err := said(ctx, program, args...)
				if args[0] == "restart" {
					if times++; times == 1 {
						if name == "not seen" {
							w.shows = ""
						}
						<-ctx.Done()
						return "", errors.New("signal: killed")
					}
				}
				return out, err
			}
			if got := s.put(t.Context(), request(next)); got != want {
				t.Errorf("%s, %s: %s", kind, name, got)
			}
			if want == handover.Shown {
				same(t, s, holds(p, next), hidden(p, "previous", old))
			} else {
				same(t, s, holds(p, old))
			}
		}
	}
}

func TestHowAProgramIsTold(t *testing.T) {
	s, w := newServer(t, kinds()["one file"], newAuthorities(t).issue(t, nil, "shop.example.com"))
	w.restarts, s.waits.tell = true, 20*time.Millisecond
	said := s.run
	ends := errors.New("exit status 1")
	for name, c := range map[string]struct {
		slow, over bool // it takes longer than it may, or than the whole request may
		says       error
		want       func(error) bool
	}{
		"it starts":                 {false, false, nil, func(err error) bool { return err == nil }},
		"it starts at the last":     {true, false, nil, func(err error) bool { return err == nil }},
		"it does not start":         {false, false, ends, func(err error) bool { return errors.Is(err, ends) }},
		"it is at it still":         {true, false, ends, func(err error) bool { return errors.Is(err, errSlow) }},
		"the request is at its end": {true, true, ends, func(err error) bool { return errors.Is(err, ends) }},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		s.run = func(within context.Context, program string, args ...string) (string, error) {
			if args[0] != "restart" {
				return said(within, program, args...)
			}
			if c.over {
				cancel()
			}
			if c.slow {
				<-within.Done()
			}
			return "", c.says
		}
		if err := s.tell(ctx, w.p); !c.want(err) {
			t.Errorf("%s: %v", name, err)
		}
		cancel()
	}

	// The container that is sent the signal is the one that was asked about.
	now, problem := "true false 4321\n", error(nil)
	s.run = func(context.Context, string, ...string) (string, error) { return now, problem }
	s.signal = func(_ int, still func() bool) error {
		if !still() {
			t.Error("it is the same one, and is told nothing")
		}
		if now = "true false 4322\n"; still() {
			t.Error("another one is told")
		}
		if now, problem = "true false 4321\n", errors.New("no such container"); still() {
			t.Error("one that is gone is told")
		}
		return nil
	}
	if err := s.tell(t.Context(), place{Container: "web"}); err != nil {
		t.Error(err)
	}
}

// What is there already may come to be shown only now.
func TestWhatIsThereIsWaitedFor(t *testing.T) {
	a := newAuthorities(t)
	next := a.issue(t, nil, "shop.example.com")
	for kind, p := range kinds() {
		s, w := newServer(t, p, next)
		w.restarts, w.late = true, 1
		if got := s.put(t.Context(), request(next)); got != handover.Shown || w.told != nil {
			t.Errorf("%s: %s, told %q", kind, got, w.told)
		}
		// Alone, and nobody knows that it was so before.
		for _, restarts := range []bool{true, false} {
			w.restarts, w.chain = restarts, []string{}
			if got := s.put(t.Context(), request(next)); got != handover.Alone {
				t.Errorf("%s: %s, shown alone", kind, got)
			}
		}
	}
	for _, c := range []struct {
		is          shown
		below       []string
		never, want bool
	}{
		{shown{"a", "b", "c"}, []string{"b", "c"}, false, true}, {shown{"a", "b"}, []string{"b", "c"}, false, false},
		{shown{"a"}, []string{"b"}, false, false}, {shown{"a"}, []string{"b"}, true, true}, {shown{"a", "x"}, []string{"b"}, true, false}, {shown{"a"}, nil, false, true},
	} {
		if c.is.whole(c.below, c.never) != c.want {
			t.Errorf("%q of %q, %v", c.is, c.below, c.never)
		}
	}
}

// The files before are kept until the new ones were seen in use, and may be damaged.
func TestWhatIsDamagedDoesNotComeBack(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	for kind, p := range kinds() {
		s, _ := newServer(t, p, next)
		for name := range hidden(p, "before", old) {
			write(t, s, name, "nothing of use", 0o600)
		}
		if err := s.Finish(); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
		if is, err := s.current(p); err != nil || is.Fingerprint != next.fingerprint() {
			t.Errorf("%s: %v, %v", kind, is.Fingerprint, err)
		}
	}
}

// What went wrong is for who looks at the server.
func TestTheJournalSaysWhy(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	for kind, p := range kinds() {
		for name, c := range map[string]struct {
			change func(*testing.T, *Server, *handover.Request)
			want   handover.Result
		}{
			"no such place": {func(_ *testing.T, _ *Server, q *handover.Request) { q.Place = "other" }, handover.NoPlace},
			"no file":       {func(t *testing.T, s *Server, _ *handover.Request) { must(t, os.Remove(s.at(p.Certificate))) }, handover.NoFiles},
			"no folder": {func(t *testing.T, s *Server, _ *handover.Request) {
				must(t, os.RemoveAll(s.at(filepath.Dir(p.Certificate))))
			}, handover.NoFiles},
			"no certificate": {func(t *testing.T, s *Server, _ *handover.Request) {
				write(t, s, p.Certificate, "nothing of use", 0o600)
			}, handover.NoFiles},
		} {
			s, _ := newServer(t, p, old)
			q := request(next)
			c.change(t, s, &q)
			if got := s.put(t.Context(), q); got != c.want || !strings.HasPrefix(fmt.Sprint(s.log), q.Place+": ") {
				t.Errorf("%s, %s: %s, and the journal says %q", kind, name, got, s.log)
			}
		}
	}
}

// What Docker says of a container that it starts again and again, or that is out.
func TestWhatDockerSaysOfAContainer(t *testing.T) {
	s, _ := newServer(t, kinds()["one file"], newAuthorities(t).issue(t, nil, "shop.example.com"))
	for said, want := range map[string]state{
		"true false 4321\n":  {known: true, running: true, reloads: true, process: 4321},
		"true true 0\n":      {known: true, reloads: true},
		"true true 4321\n":   {known: true, reloads: true, process: 4321},
		"false true 0\n":     {known: true, reloads: true},
		"false false 4321\n": {known: true, reloads: true, ended: true, process: 4321},
		"true false 0\n":     {known: true, reloads: true},
		"true false 1\n":     {known: true, reloads: true, process: 1}, // no container is the first program of a server
		"false false 0\n":    {known: true, reloads: true, ended: true},
		"true\n":             {},
		"":                   {},
	} {
		s.run = func(context.Context, string, ...string) (string, error) { return said, nil }
		if got, err := s.state(t.Context(), place{Container: "web"}); got != want || (err == nil) != want.known {
			t.Errorf("%q is %+v, %v", said, got, err)
		}
	}
}
