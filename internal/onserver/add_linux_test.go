package onserver

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/handover"
)

// machine is a server whose programs answer from a list.
type machine struct {
	t       *testing.T
	running []string          // units
	says    map[string]string // what a program writes
	shows   map[string]string // the certificate at address/name, and those it is sent with
	ran     []string          // what was changed with systemctl
	refuses string            // a systemctl command that fails
	silent  bool              // systemd does not listen for Rootwell
}

func (m *machine) run(_ context.Context, program string, args ...string) (string, error) {
	line := strings.Join(append([]string{program}, args...), " ")
	if unit, ok := strings.CutPrefix(line, "/usr/bin/systemctl show --property=LoadState,ActiveState,CanReload -- "); ok {
		if !slices.Contains(m.running, unit) {
			return "LoadState=not-found\nActiveState=inactive\nCanReload=no\n", nil
		}
		reloads := map[bool]string{true: "no", false: "yes"}[unit == "mail.service"]
		return "LoadState=loaded\nActiveState=active\nCanReload=" + reloads + "\n", nil
	}
	if name, ok := strings.CutPrefix(line, "/usr/bin/docker inspect --type=container --format={{.State.Running}} {{.State.Restarting}} {{.State.Pid}} -- "); ok && name == "web" {
		return "true false 4321\n", nil
	}
	if line == "/usr/bin/systemctl is-active -- rootwell-deliver.socket" {
		if m.silent {
			return "inactive\n", errors.New("exit status 3")
		}
		return "active\n", nil
	}
	if do, ok := strings.CutPrefix(line, "/usr/bin/systemctl "); ok {
		m.ran = append(m.ran, do)
		if m.refuses != "" && strings.HasPrefix(do, m.refuses) {
			return "", errors.New("exit status 1")
		}
		return "", nil
	}
	if said, ok := m.says[line]; ok {
		return said, nil
	}
	return "", errors.New("exit status 1")
}

func (m *machine) look(_ context.Context, at, as string) (shown, error) {
	if is, ok := m.shows[at+" "+as]; ok {
		return strings.Fields(is), nil
	}
	return nil, errors.New("nobody is there")
}

const nginxSays = "/usr/sbin/nginx -T"

// newMachine is a server with the program in its place, and Rootwell's folder.
func newMachine(t *testing.T) (*Server, *machine) {
	m := &machine{t: t, says: map[string]string{}, shows: map[string]string{}}
	s := &Server{base: t.TempDir(), owner: uint32(os.Getuid()), now: func() time.Time { return noon }, cut: func() {}, deaf: func() {}, log: &strings.Builder{},
		run: m.run, look: m.look, waits: waits{tell: time.Second, show: 20 * time.Millisecond, between: time.Millisecond, lock: 20 * time.Millisecond, read: time.Second}}
	write(t, s, Program, "the program", 0o755)
	must(t, os.MkdirAll(s.at(Folder), 0o750), os.MkdirAll(s.at(units), 0o755))
	return s, m
}

// answer has a person type lines, and returns what they read.
func answer(t *testing.T, s *Server, lines ...string) (string, error) {
	t.Helper()
	var out strings.Builder
	err := s.Add(t.Context(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out)
	return out.String(), err
}

func says(t *testing.T, said string, all ...string) {
	t.Helper()
	for _, want := range all {
		if !strings.Contains(said, want) {
			t.Errorf("it does not say %q:\n%s", want, said)
		}
	}
}

func TestACertificateInUseIsChosenByItsNumber(t *testing.T) {
	a := newAuthorities(t)
	shop, mail, linked := a.issue(t, nil, "shop.example.com", "www.shop.example.com"), a.issue(t, nil, "*.example.org"), a.issue(t, nil, "old.example.com")
	s, m := newMachine(t)
	m.running = []string{"nginx.service", "haproxy.service", "apache2.service"}
	m.says[nginxSays] = "# configuration file /etc/nginx/nginx.conf:\nserver { ssl_certificate /etc/ssl/shop.crt; ssl_certificate_key /etc/ssl/shop.key; }\n" +
		"server { ssl_certificate /etc/letsencrypt/live/old/fullchain.pem; ssl_certificate_key /etc/letsencrypt/live/old/privkey.pem; }\n" +
		"server { ssl_certificate /home/me/a.crt; ssl_certificate_key /home/me/a.key; }\n"
	m.says["/usr/sbin/apache2ctl -t -D DUMP_INCLUDES"] = "  (*) /etc/apache2/apache2.conf\n"
	write(t, s, "/etc/apache2/apache2.conf", "SSLCertificateFile /etc/ssl/shop.crt\nSSLCertificateKeyFile /etc/ssl/shop.key\nSSLCertificateFile /etc/ssl/gone.crt\n"+
		"<VirtualHost *:8443>\nSSLCertificateFile /etc/ssl/two.crt\nSSLCertificateKeyFile /etc/ssl/two.key\nSSLCertificateChainFile /etc/ssl/below.crt\n</VirtualHost>\n"+
		"<VirtualHost *:9443>\nSSLCertificateFile /etc/ssl/three.crt\nSSLCertificateKeyFile /etc/ssl/three.key\nSSLCertificateChainFile ${X}/below.crt\n</VirtualHost>\n", 0o644)
	write(t, s, haproxyCfg, "  bind :443 ssl crt /etc/haproxy/certs\n", 0o644)
	write(t, s, "/etc/haproxy/certs/mail.pem", mail.certificate()+mail.private(), 0o600)
	write(t, s, "/etc/haproxy/certs/.mail.pem.rootwell-previous", "", 0o600)
	write(t, s, "/etc/ssl/shop.crt", shop.certificate(), 0o644)
	two := a.issue(t, nil, "two.example.com") // it could be kept up to date, but for one line of the settings
	write(t, s, "/etc/ssl/two.crt", two.certificate(), 0o644)
	write(t, s, "/etc/ssl/two.key", two.private(), 0o600)
	write(t, s, "/etc/ssl/shop.key", shop.private(), 0o644)
	write(t, s, "/etc/letsencrypt/archive/old/fullchain1.pem", linked.certificate(), 0o644)
	write(t, s, "/etc/letsencrypt/archive/old/privkey1.pem", linked.private(), 0o600)
	must(t, os.MkdirAll(s.at("/etc/letsencrypt/live/old"), 0o755),
		os.Symlink("../../archive/old/fullchain1.pem", s.at("/etc/letsencrypt/live/old/fullchain.pem")),
		os.Symlink("../../archive/old/privkey1.pem", s.at("/etc/letsencrypt/live/old/privkey.pem")))
	m.shows["127.0.0.1:443 shop.example.com"] = shop.fingerprint()
	m.shows["127.0.0.1:443 rootwell.example.org"] = shop.fingerprint() // not its own
	before := tree(t, s)

	said, err := answer(t, s, "1", "no")
	if !errors.Is(err, ErrStopped) {
		t.Fatal(err)
	}
	says(t, said, "  1  shop.example.com, www.shop.example.com, until 14 February 2027\n     nginx and apache2, /etc/ssl/shop.crt and /etc/ssl/shop.key\n",
		"  2  *.example.org, until 14 February 2027\n     haproxy, /etc/haproxy/certs/mail.pem\n", "  3  Files of another program\n",
		"Left out: /etc/letsencrypt/live/old/fullchain.pem and /etc/letsencrypt/live/old/privkey.pem, which nginx uses: ", "who made them keeps them up to date.\n",
		"Left out: /etc/ssl/gone.crt, which apache2 uses: it is not there.\n",
		"Left out: /etc/ssl/two.crt and /etc/ssl/two.key, which apache2 uses: its settings name one more file for the same website (SSLCertificateChainFile), and would go on with the old content of that one. To have it all in one:\n"+
			"     1. sudo sh -c '(echo; cat /etc/ssl/below.crt) >> /etc/ssl/two.crt'\n     2. Take the line SSLCertificateChainFile out of the settings.\n     3. sudo systemctl reload apache2.service\n     4. Start this again.\n",
		"Left out: /etc/ssl/three.crt and /etc/ssl/three.key, which apache2 uses: its settings name one more file for the same website (SSLCertificateChainFile), and would go on with the old content of that one.\n",
		"Rootwell replaces:\n\n  /etc/ssl/shop.crt\n  /etc/ssl/shop.key\n\nIt does so only with a certificate for shop.example.com and www.shop.example.com.\nThen it has nginx read them, without a break.\nAfter that it has apache2 read them, without a break. It takes the word of apache2 for it.\n")
	if strings.Contains(said, "/home/me") || strings.Contains(said, "cannot see which certificate") {
		t.Errorf("it says\n%s", said)
	}
	same(t, s, before)
	for _, lines := range [][]string{{}, {""}, {"0"}, {"6"}, {"shop"}, {"1", ""}, {"1"}, {"1", "y"}} {
		if said, err := answer(t, s, lines...); err == nil {
			t.Errorf("%q was taken:\n%s", lines, said)
		}
	}
	if same(t, s, before); m.ran != nil {
		t.Errorf("systemd was told %q", m.ran)
	}

	said, err = answer(t, s, "1", "Yes")
	must(t, err)
	says(t, said, "Every account on this server can read the key. If only root is to read it: sudo chmod o-r /etc/ssl/shop.key\n", "pick: shop.example.com\n")
	p, err := s.place("shop.example.com")
	if err != nil || p.written() != (place{Names: []string{"shop.example.com", "www.shop.example.com"}, Certificate: "/etc/ssl/shop.crt", Key: "/etc/ssl/shop.key", Unit: "nginx.service",
		Also: []string{"apache2.service"}, Look: "127.0.0.1:443", As: "shop.example.com"}).written() {
		t.Fatalf("%v, %v", p, err)
	}
	if want := []string{"daemon-reload", "enable -- rootwell-deliver-finish.service", "enable --now -- rootwell-deliver.socket"}; !slices.Equal(m.ran, want) {
		t.Errorf("systemd was told %q", m.ran)
	}

	// The second one, which no address shows.
	said, err = answer(t, s, "1", "8443", "x", "", "yes")
	must(t, err)
	says(t, said, "Kept up to date already: shop.example.com\n", "Nothing on port 8443 shows this certificate.\n", "That is not the number of a port.\n",
		"It cannot see which certificate haproxy shows, and takes its word.\n", "pick: all.example.org\n")
	if strings.Contains(said, "Every account") {
		t.Error("a key that only root can read is warned of")
	}
	if p, err := s.place("all.example.org"); err != nil || p.Key != "" || p.Look != "" || p.Certificate != "/etc/haproxy/certs/mail.pem" {
		t.Errorf("%v, %v", p, err)
	}
	unit, err := os.ReadFile(s.at(units + "/rootwell-deliver@.service.d/places.conf"))
	must(t, err)
	says(t, string(unit), "\nReadWritePaths=-/etc/haproxy/certs -/etc/ssl\nIPAddressAllow=127.0.0.1\n")
}

func TestFilesOfAnotherProgram(t *testing.T) {
	a := newAuthorities(t)
	mail := a.issue(t, nil, "mail.example.com")
	s, m := newMachine(t)
	m.running = []string{"mail.service"}
	write(t, s, "/etc/mail/cert.pem", mail.certificate(), 0o644)
	write(t, s, "/etc/mail/key.pem", mail.private(), 0o600)
	write(t, s, "/etc/mail/both.pem", mail.private()+mail.certificate(), 0o600)
	m.shows["127.0.0.1:465 mail.example.com"] = mail.fingerprint()
	for name, lines := range map[string][]string{
		"no path":                {"1", "cert.pem"},
		"no such file":           {"1", "/etc/mail/no.pem", "/etc/mail/key.pem"},
		"a file of an account":   {"1", "/home/me/cert.pem"},
		"the key of nobody":      {"1", "/etc/mail/cert.pem", "/etc/mail/cert.pem"},
		"no service":             {"1", "/etc/mail/both.pem", ""},
		"an unknown service":     {"1", "/etc/mail/both.pem", "postfix"},
		"no name of one":         {"1", "/etc/mail/both.pem", "mail; id"},
		"an unknown container":   {"1", "/etc/mail/both.pem", "docker:mail"},
		"no name of a container": {"1", "/etc/mail/both.pem", "docker:"},
		"no yes":                 {"1", "/etc/mail/both.pem", "none"},
	} {
		if name != "no yes" { // what is refused is not saved by what comes after it
			lines = append(lines, "", "yes")
		}
		if said, err := answer(t, s, lines...); err == nil {
			t.Errorf("%s was taken:\n%s", name, said)
		}
	}
	if m.ran != nil {
		t.Errorf("systemd was told %q", m.ran)
	}
	said, err := answer(t, s, "1", "/etc/mail/cert.pem", "/etc/mail/key.pem", "mail", "465", "yes")
	must(t, err)
	says(t, said, "No certificate that Rootwell could keep up to date was found by itself.", "Then it restarts mail, which cannot read new files while it runs: it is away for a moment.\n")
	if p, err := s.place("mail.example.com"); err != nil || p.Unit != "mail.service" || p.Look != "127.0.0.1:465" {
		t.Errorf("%v, %v", p, err)
	}
	if said, err = answer(t, s, "1", "/etc/mail/cert.pem", "/etc/mail/key.pem", "mail", "465", "yes"); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("the same files twice: %v\n%s", err, said)
	}
	said, err = answer(t, s, "1", "/etc/mail/both.pem", "docker:web", "", "yes")
	must(t, err)
	says(t, said, "Then it sends container web the signal HUP, and on that the program there has to read them.\n", "pick: mail.example.com-2\n")
	if err := s.Remove(t.Context(), "mail.example.com-2", &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	said, err = answer(t, s, "1", "/etc/mail/both.pem", "none", "yes")
	must(t, err)
	says(t, said, "No program is told of it: what reads the files has to notice by itself.\n")
}

func TestAWebsiteThatHasNoCertificate(t *testing.T) {
	a := newAuthorities(t)
	for unit, c := range map[string]struct{ files, lines string }{
		"nginx.service":   {"/etc/ssl/rootwell/all.shop.example.com/fullchain.pem /etc/ssl/rootwell/all.shop.example.com/privkey.pem", "  ssl_certificate     /etc/ssl/rootwell/all.shop.example.com/fullchain.pem;\n  ssl_certificate_key /etc/ssl/rootwell/all.shop.example.com/privkey.pem;\n"},
		"apache2.service": {"/etc/ssl/rootwell/all.shop.example.com/fullchain.pem /etc/ssl/rootwell/all.shop.example.com/privkey.pem", "  SSLCertificateFile    /etc/ssl/rootwell/all.shop.example.com/fullchain.pem\n"},
		"haproxy.service": {"/etc/ssl/rootwell/all.shop.example.com/website.pem", "  bind :443 ssl crt /etc/ssl/rootwell/all.shop.example.com/website.pem\n"},
	} {
		t.Run(unit, func(t *testing.T) {
			s, m := newMachine(t)
			m.running = []string{unit}
			for _, names := range []string{"", "https://shop.example.com", "shop.example.com/x", "192.0.2.1:443", strings.Repeat("a.example.com ", 101)} {
				if said, err := answer(t, s, "2", names); err == nil {
					t.Errorf("%q was taken:\n%s", names, said)
				}
			}
			if _, err := answer(t, s, "2", "shop.example.com", "", "no"); !errors.Is(err, ErrStopped) {
				t.Fatal(err)
			}
			if _, err := os.Lstat(s.at(made)); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("files were made without a yes")
			}
			said, err := answer(t, s, "2", "*.Shop.example.com, shop.example.com", "443", "yes")
			must(t, err)
			says(t, said, "Rootwell makes, with a placeholder in them for now, and later replaces:", c.lines, "sudo systemctl reload "+unit+"\n", "pick: all.shop.example.com\n")
			p, err := s.place("all.shop.example.com")
			if err != nil || strings.Join(p.files(), " ") != c.files || p.Look != "127.0.0.1:443" || p.As != "shop.example.com" || !slices.Equal(p.Names, []string{"*.shop.example.com", "shop.example.com"}) {
				t.Fatalf("%v, %v", p, err)
			}
			info, err := os.Stat(s.at(p.files()[len(p.files())-1]))
			if err != nil || info.Mode() != 0o600 {
				t.Errorf("the key has the rights %v", info.Mode())
			}
			var list strings.Builder
			must(t, s.List(t.Context(), &list))
			says(t, list.String(), "a placeholder, until Rootwell puts a certificate there\n")
			// Any certificate is newer than the placeholder.
			next := a.issue(t, func(c1 *x509.Certificate) { c1.NotBefore = noon.AddDate(-1, 0, 0) }, "*.shop.example.com", "shop.example.com")
			q := request(next)
			q.Place = p.name
			m.shows["127.0.0.1:443 shop.example.com"] = next.fingerprint() + " " + next.below()[0]
			if got := s.put(t.Context(), q); got != handover.Shown {
				t.Error(got)
			}
			if is, err := s.current(p); err != nil || is.Fingerprint != next.fingerprint() {
				t.Error("it is not in its place")
			}
			if _, err := answer(t, s, "2", "*.shop.example.com", "443", "yes"); err == nil || !strings.Contains(err.Error(), "is there already") {
				t.Errorf("the same website twice: %v", err)
			}
		})
	}
	// With two web servers, the person says which.
	s, m := newMachine(t)
	m.running = []string{"nginx.service", "apache2.service"}
	_, err := answer(t, s, "2", "shop.example.com", "apache2", "", "yes")
	must(t, err)
	if p, err := s.place("shop.example.com"); err != nil || p.Unit != "apache2.service" || p.Look != "" {
		t.Errorf("%v, %v", p, err)
	}
}

func TestAddNeedsRootwellBeside(t *testing.T) {
	for name, change := range map[string]func(s *Server) error{
		"no folder":             func(s *Server) error { return os.Remove(s.at(Folder)) },
		"a folder of anybody":   func(s *Server) error { return os.Chmod(s.at(Folder), 0o777) },
		"a folder of Docker's":  func(s *Server) error { return os.Chmod(s.at(Folder), 0o755) },
		"one others may enter":  func(s *Server) error { return os.Chmod(s.at(Folder), 0o751) },
		"the program elsewhere": func(s *Server) error { return os.Remove(s.at(Program)) },
		"a program of anybody":  func(s *Server) error { return os.Chmod(s.at(Program), 0o777) },
	} {
		s, m := newMachine(t)
		must(t, change(s))
		if said, err := answer(t, s, "1"); err == nil || said != "" || m.ran != nil {
			t.Errorf("%s: %v, after %q", name, err, said)
		}
	}
}

// What systemd does not take leaves no place behind.
func TestSystemdThatRefuses(t *testing.T) {
	a := newAuthorities(t)
	mail := a.issue(t, nil, "mail.example.com")
	for _, refuses := range []string{"daemon-reload", "enable --now", "enable -- "} {
		s, m := newMachine(t)
		m.refuses = refuses
		write(t, s, "/etc/mail/both.pem", mail.private()+mail.certificate(), 0o600)
		if _, err := answer(t, s, "1", "/etc/mail/both.pem", "none", "yes"); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
			t.Errorf("%s: %v", refuses, err)
		}
		if all, damaged, err := s.places(); err != nil || len(all)+len(damaged) != 0 {
			t.Errorf("%s left %v", refuses, all)
		}
		if left, _ := filepath.Glob(s.at(units + "/*")); len(left) != 0 {
			t.Errorf("%s left %q", refuses, left)
		}
	}
}

func TestAPlaceIsForgotten(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "mail.example.com"), a.issue(t, nil, "mail.example.com")
	s, m := newMachine(t)
	write(t, s, "/etc/mail/both.pem", old.certificate()+old.private(), 0o600)
	before := tree(t, s)
	_, err := answer(t, s, "1", "/etc/mail/both.pem", "none", "yes")
	must(t, err)
	q := request(next)
	q.Place = "mail.example.com"
	if got := s.put(t.Context(), q); got != handover.Placed {
		t.Fatal(got)
	}
	m.ran = nil
	var out strings.Builder
	for _, name := range []string{"mail", "", "../../ssl/mail", "MAIL.example.com"} {
		if err := s.Remove(t.Context(), name, &out); err == nil || err.Error() != "there is no place of that name" {
			t.Errorf("%q: %v", name, err)
		}
	}
	must(t, s.Remove(t.Context(), "mail.example.com", &out))
	if want := "Rootwell keeps mail.example.com up to date no more. Its files stay as they are.\n"; out.String() != want {
		t.Errorf("it says %q", out.String())
	}
	// The new certificate stays, the older key goes, and systemd knows nothing of it.
	before["/etc/mail/both.pem"] = next.certificate() + next.private()
	same(t, s, before)
	if want := []string{"disable --now -- rootwell-deliver.socket rootwell-deliver-finish.service", "daemon-reload"}; !slices.Equal(m.ran, want) {
		t.Errorf("systemd was told %q", m.ran)
	}
	if left, _ := filepath.Glob(s.at(units + "/*")); len(left) != 0 {
		t.Errorf("left: %q", left)
	}
	out.Reset()
	must(t, s.List(t.Context(), &out))
	says(t, out.String(), "Rootwell keeps nothing up to date on this server.")

	// One that is damaged can be forgotten too.
	write(t, s, Places+"/broken.json", "{", 0o644)
	must(t, s.Remove(t.Context(), "broken", &out))
	if all, damaged, err := s.places(); err != nil || len(all)+len(damaged) != 0 {
		t.Error("the damaged one is still there")
	}
}

func TestWhatSystemdIsTold(t *testing.T) {
	files := unitFiles([]place{
		{Certificate: "/etc/ssl/b/a.crt", Key: "/etc/ssl/keys/a.key", Look: "127.0.0.1:443"},
		{Certificate: "/etc/ssl/b/c.pem", Look: "[2001:db8::1]:8443"},
		{Certificate: "/etc/ssl/b/d.pem", Look: "127.0.0.1:465"},
	})
	if len(files) != 5 {
		t.Errorf("%d files", len(files))
	}
	says(t, files["rootwell-deliver@.service.d/places.conf"], "\nReadWritePaths=-/etc/ssl/b -/etc/ssl/keys\nIPAddressAllow=127.0.0.1 2001:db8::1\n")
	says(t, files["rootwell-deliver-finish.service.d/places.conf"], "\nReadWritePaths=-/etc/ssl/b -/etc/ssl/keys\n")
	if strings.Contains(files["rootwell-deliver-finish.service.d/places.conf"], "IPAddressAllow") {
		t.Error("the one that finishes may speak to somebody")
	}
	for name, unit := range files {
		if strings.HasSuffix(name, ".service") {
			says(t, unit, "\nNoNewPrivileges=yes\n", "\nCapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE\n", "\nProtectSystem=strict\n", "ExecStart=/usr/local/sbin/rootwell-deliver ")
		}
	}
	says(t, files["rootwell-deliver@.service"], "\nIPAddressDeny=any\n")
	says(t, files["rootwell-deliver.socket"], "\nListenStream=/srv/rootwell/delivery/socket\nSocketMode=0666\nDirectoryMode=0700\n", "\nRemoveOnStop=yes\n")
}

func TestItLooksOnEveryAddressOfTheServer(t *testing.T) {
	a := newAuthorities(t)
	shop := a.issue(t, nil, "*.example.com", "shop.example.org")
	s, m := newMachine(t)
	own := ""
	addresses, _ := net.InterfaceAddrs()
	for _, at := range addresses {
		if n, ok := at.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			own = n.IP.String()
		}
	}
	f := found{place: place{Names: handover.Names(leaf(t, shop)), Unit: "nginx.service"}, is: leafOf{Fingerprint: shop.fingerprint()}}
	if s.find(t.Context(), &f, "443"); f.Look != "" {
		t.Errorf("found at %s, where nobody is", f.Look)
	}
	m.shows["[::1]:443 shop.example.org"] = shop.fingerprint()
	if s.find(t.Context(), &f, "443"); f.Look != "[::1]:443" || f.As != "shop.example.org" {
		t.Errorf("found at %q for %q", f.Look, f.As)
	}
	if own != "" {
		f.Look, f.As = "", ""
		m.shows = map[string]string{net.JoinHostPort(own, "443") + " shop.example.org": shop.fingerprint()}
		if s.find(t.Context(), &f, "443"); f.Look != net.JoinHostPort(own, "443") {
			t.Errorf("found at %q", f.Look)
		}
	}
	if got := asked([]string{"*.example.com"}); got != "rootwell.example.com" {
		t.Errorf("a wildcard is asked for as %q", got)
	}
}

func leaf(t *testing.T, i issued) *x509.Certificate {
	c, err := x509.ParseCertificate(i.chain[0])
	must(t, err)
	return c
}

// A file goes to one place, whoever reads it.
func TestFilesThatOverlap(t *testing.T) {
	a := newAuthorities(t)
	shop := a.issue(t, nil, "shop.example.com")
	const crt, key, other = "/etc/ssl/shop.crt", "/etc/ssl/shop.key", "/etc/ssl/other.key"
	nobody := place{name: "nobody", Names: []string{"shop.example.com"}, Certificate: crt, Key: key}
	elsewhere := place{name: "elsewhere", Names: []string{"shop.example.com"}, Certificate: crt, Key: other, Unit: "mail.service"}
	mail := place{name: "mail", Names: []string{"shop.example.com"}, Certificate: crt, Key: key, Unit: "mail.service"}
	for name, c := range map[string]struct {
		have     []place
		apache   string // the key it uses
		says     []string
		not      string
		programs []string
	}{
		"both read them":         {nil, key, []string{"nginx and apache2, " + crt + " and " + key}, "already", []string{"nginx.service", "apache2.service"}},
		"another key with it":    {nil, other, []string{"     nginx, " + crt, "Left out: " + crt + " and " + other + ", which apache2 uses: nginx uses one of them too. Start this again for it afterwards.\n"}, "already", []string{"nginx.service"}},
		"a place for nobody":     {[]place{nobody}, key, []string{"Kept up to date already: nobody\n", "No certificate that Rootwell could keep"}, "not told", nil},
		"a place of other files": {[]place{elsewhere}, key, []string{"Kept up to date already: elsewhere\n", "No certificate that Rootwell could keep"}, "not told", nil},
		"a place for the mail":   {[]place{mail}, key, []string{"Kept up to date already as mail, but nginx is not told of it yet.\n", "which apache2 uses: nginx uses one of them too.", "up to date already, as mail:\n\n  " + crt + "\n  " + key + "\n"}, "Left out: " + crt + " and " + other, []string{"mail.service", "nginx.service"}},
	} {
		s, m := newMachine(t)
		m.running = []string{"nginx.service", "apache2.service", "mail.service"}
		m.says[nginxSays] = "# configuration file /etc/nginx/nginx.conf:\nserver { ssl_certificate " + crt + "; ssl_certificate_key " + key + "; }\n"
		m.says["/usr/sbin/apache2ctl -t -D DUMP_INCLUDES"] = "  (*) /etc/apache2/apache2.conf\n"
		write(t, s, "/etc/apache2/apache2.conf", "SSLCertificateFile "+crt+"\nSSLCertificateKeyFile "+c.apache+"\n", 0o644)
		write(t, s, crt, shop.certificate(), 0o644)
		for _, name := range []string{key, other} {
			write(t, s, name, shop.private(), 0o600)
		}
		for _, p := range c.have {
			write(t, s, Places+"/"+p.name+".json", p.written(), 0o644)
		}
		m.shows["127.0.0.1:443 shop.example.com"] = shop.fingerprint()
		said, err := answer(t, s, "1", "yes")
		if says(t, said, c.says...); strings.Contains(said, c.not) {
			t.Errorf("%s: it says %q:\n%s", name, c.not, said)
		}
		all, _, problem := s.places()
		must(t, problem)
		if c.programs == nil {
			if err == nil || len(all) != len(c.have) {
				t.Errorf("%s: %v, %v", name, all, err)
			}
		} else if err != nil || len(all) != 1 || !slices.Equal(all[0].programs(), c.programs) {
			t.Errorf("%s: %v, %v", name, all, err)
		}
	}

	// Somebody else was quicker.
	s, _ := newMachine(t)
	must(t, s.save(t.Context(), mail, nil))
	if err := s.save(t.Context(), nobody, nil); err == nil || !strings.Contains(err.Error(), "kept up to date already") {
		t.Errorf("two places for one file: %v", err)
	}
	edit := func(p place) (place, error) { return p, nil }
	if err := s.save(t.Context(), nobody, edit); err == nil || !strings.Contains(err.Error(), "there is no nobody any more") {
		t.Errorf("a place that is gone is changed: %v", err)
	}
	must(t, s.save(t.Context(), mail, edit))
	free, err := s.lock(t.Context())
	must(t, err)
	if err := s.Repair(t.Context(), &strings.Builder{}); !errors.Is(err, errBusy) {
		t.Errorf("put right while another one is at work: %v", err)
	}
	free()
}

// The signal to a container may be for a program of another user. No place without a
// container gets that power.
func TestOnlyAContainerIsSentASignal(t *testing.T) {
	for name, c := range map[string]struct {
		all  []place
		want bool
	}{
		"none":              {[]place{{Certificate: "/etc/a/a", Unit: "nginx.service", Also: []string{"postfix.service"}}, {Certificate: "/etc/b/b"}}, false},
		"the first program": {[]place{{Certificate: "/etc/b/b"}, {Certificate: "/etc/a/a", Container: "web"}}, true},
		"one of the others": {[]place{{Certificate: "/etc/a/a", Unit: "nginx.service", Also: []string{"postfix.service", "docker:web"}}}, true},
	} {
		files := unitFiles(c.all)
		if strings.Contains(files["rootwell-deliver@.service.d/places.conf"], "\nCapabilityBoundingSet=CAP_KILL\n") != c.want {
			t.Errorf("%s:\n%s", name, files["rootwell-deliver@.service.d/places.conf"])
		}
		if strings.Contains(files["rootwell-deliver-finish.service.d/places.conf"], "CAP_KILL") {
			t.Errorf("%s: the one that finishes may end programs", name)
		}
	}
}

// Whoever presses a key in the terminal, or loses the connection, does not end it half way.
func TestItIsNotEndedHalfWay(t *testing.T) {
	a := newAuthorities(t)
	mail := a.issue(t, nil, "mail.example.com")
	s, m := newMachine(t)
	deaf, fresh := false, true
	s.deaf = func() {
		if _, err := os.Lstat(s.at(made)); fresh && !errors.Is(err, fs.ErrNotExist) {
			t.Error("files were made before")
		}
		deaf, fresh = true, false
	}
	first := func(what string) {
		t.Helper()
		if !deaf || m.ran == nil {
			t.Errorf("%s: %v, %q", what, deaf, m.ran)
		}
		deaf, m.ran = false, nil
	}
	said := s.run
	s.run = func(ctx context.Context, program string, args ...string) (string, error) {
		if slices.Contains(args, "daemon-reload") && !deaf {
			t.Error("it can be ended while systemd is told")
		}
		return said(ctx, program, args...)
	}
	m.running = []string{"nginx.service"}
	_, err := answer(t, s, "2", "shop.example.com", "", "yes")
	must(t, err)
	first("a website without a certificate")
	must(t, s.Repair(t.Context(), &strings.Builder{}))
	first("repair")
	must(t, s.Remove(t.Context(), "shop.example.com", &strings.Builder{}))
	first("remove")
	write(t, s, "/etc/mail/both.pem", mail.private()+mail.certificate(), 0o600)
	must(t, s.save(t.Context(), place{name: "mail", Names: []string{"mail.example.com"}, Certificate: "/etc/mail/both.pem"}, nil))
	first("save")
}

// The words after the files were made are those for what reads them.
func TestHowAWebsiteReadsItsFirstFiles(t *testing.T) {
	for program, want := range map[string]string{
		"docker:web": "Then have it read them: sudo docker restart web\n",
		"mail":       "Then have it read them: sudo systemctl reload mail.service\n",
		"none":       "Then have it read them.\n",
	} {
		s, m := newMachine(t)
		m.running = []string{"mail.service"}
		lines := []string{"2", "shop.example.com", program, "", "yes"}
		if program == "none" {
			lines = []string{"2", "shop.example.com", program, "yes"}
		}
		said, err := answer(t, s, lines...)
		must(t, err)
		says(t, said, want)
	}
}

// Files that are kept up to date for one program may have another one that reads them.
func TestOneMoreProgramForThePlace(t *testing.T) {
	a := newAuthorities(t)
	shop := a.issue(t, nil, "shop.example.com")
	s, m := newMachine(t)
	deaf := 0
	s.deaf = func() { deaf++ }
	m.running = []string{"nginx.service", "apache2.service", "mail.service", "haproxy.service"}
	m.says[nginxSays] = "# configuration file /etc/nginx/nginx.conf:\nserver { ssl_certificate /etc/ssl/shop.crt; ssl_certificate_key /etc/ssl/shop.key; }\n"
	write(t, s, "/etc/ssl/shop.crt", shop.certificate(), 0o644)
	write(t, s, "/etc/ssl/shop.key", shop.private(), 0o600)
	m.shows["127.0.0.1:443 shop.example.com"] = shop.fingerprint()
	_, err := answer(t, s, "1", "yes")
	must(t, err)
	if deaf == 0 {
		t.Error("a key pressed in the terminal ends it half way")
	}
	// Apache is set up with the same files later.
	m.says["/usr/sbin/apache2ctl -t -D DUMP_INCLUDES"] = "  (*) /etc/apache2/apache2.conf\n"
	write(t, s, "/etc/apache2/apache2.conf", "SSLCertificateFile /etc/ssl/shop.crt\nSSLCertificateKeyFile /etc/ssl/shop.key\n", 0o644)
	before, err := s.place("shop.example.com")
	must(t, err)
	if said, err := answer(t, s, "1", "no"); !errors.Is(err, ErrStopped) {
		t.Fatalf("%v\n%s", err, said)
	}
	if p, err := s.place("shop.example.com"); err != nil || p.written() != before.written() {
		t.Errorf("without a yes it is %v, %v", p, err)
	}
	said, err := answer(t, s, "1", "yes")
	must(t, err)
	says(t, said, "Kept up to date already as shop.example.com, but apache2 is not told of it yet.\n",
		"Once nginx took them, it has apache2 read them, without a break.\n", "Done. Apache2 is told from the next certificate on.\n")
	said, err = answer(t, s, "1", "/etc/ssl/shop.crt", "/etc/ssl/shop.key", "mail", "yes")
	must(t, err)
	says(t, said, "Kept up to date already: shop.example.com\n", "Once nginx took them, it restarts mail, which cannot read new files while it runs: it is away for a moment.\n")
	said, err = answer(t, s, "1", "/etc/ssl/shop.crt", "/etc/ssl/shop.key", "docker:web", "yes")
	must(t, err)
	says(t, said, "it sends container web the signal HUP", "Done. Container web is told from")
	p, err := s.place("shop.example.com")
	if before.Also = []string{"apache2.service", "mail.service", "docker:web"}; err != nil || p.written() != before.written() {
		t.Errorf("%v, %v", p, err)
	}
	unit, err := os.ReadFile(s.at(units + "/rootwell-deliver@.service.d/places.conf"))
	must(t, err)
	says(t, string(unit), "\nCapabilityBoundingSet=CAP_KILL\n")
	write(t, s, "/etc/mail/both.pem", shop.private()+shop.certificate(), 0o600)
	write(t, s, "/etc/mail/key.pem", shop.private(), 0o600)
	_, err = answer(t, s, "1", "/etc/mail/both.pem", "none", "yes")
	must(t, err)
	for name, lines := range map[string][]string{
		"the same program again":   {"1", "/etc/ssl/shop.crt", "/etc/ssl/shop.key", "apache2", "yes"},
		"no program":               {"1", "/etc/ssl/shop.crt", "/etc/ssl/shop.key", "none", "yes"},
		"another key with them":    {"1", "/etc/ssl/shop.crt", "/etc/mail/key.pem", "haproxy", "yes"},
		"a place without programs": {"1", "/etc/mail/both.pem", "haproxy", "yes"},
	} {
		if said, err := answer(t, s, lines...); err == nil || !strings.Contains(err.Error(), "up to date already") {
			t.Errorf("%s: %v\n%s", name, err, said)
		}
	}
	if m.refuses = "enable --now"; true {
		if _, err := answer(t, s, "1", "/etc/ssl/shop.crt", "/etc/ssl/shop.key", "haproxy", "yes"); err == nil {
			t.Error("systemd refuses, and it is done")
		}
		m.refuses = ""
	}
	if p, err := s.place("shop.example.com"); err != nil || p.written() != before.written() {
		t.Errorf("what systemd refused stays: %v, %v", p, err)
	}
	for _, unit := range []string{"a.service", "b.service"} {
		m.running = append(m.running, unit)
		_, err = answer(t, s, "1", "/etc/ssl/shop.crt", "/etc/ssl/shop.key", unit, "yes")
	}
	if err != nil {
		t.Errorf("six programs: %v", err)
	}
	if _, err = answer(t, s, "1", "/etc/ssl/shop.crt", "/etc/ssl/shop.key", "haproxy", "yes"); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Errorf("a seventh: %v", err)
	}
}

// What goes to an address of this server and on into a container, goes to the network
// of the container, which the service that looks there has to be let into.
func TestAContainerIsLookedAtThroughItsNetwork(t *testing.T) {
	const (
		which  = "/usr/bin/docker inspect --type=container --format={{range $name, $of := .NetworkSettings.Networks}}{{$name}} {{end}} -- web"
		subnet = "/usr/bin/docker network inspect --format={{range .IPAM.Config}}{{.Subnet}} {{end}} -- "
		config = units + "/rootwell-deliver@.service.d/places.conf"
	)
	a := newAuthorities(t)
	shop := a.issue(t, nil, "shop.example.com")
	add := func(t *testing.T, says map[string]string, port string) (*Server, *machine, error) {
		s, m := newMachine(t)
		write(t, s, "/etc/web/both.pem", shop.private()+shop.certificate(), 0o600)
		m.shows["127.0.0.1:8443 shop.example.com"] = shop.fingerprint()
		maps.Copy(m.says, says)
		_, err := answer(t, s, "1", "/etc/web/both.pem", "docker:web", port, "yes")
		return s, m, err
	}
	allowed := func(s *Server) string {
		unit, err := os.ReadFile(s.at(config))
		must(t, err)
		_, rest, _ := strings.Cut(string(unit), "\nIPAddressAllow=")
		line, _, _ := strings.Cut(rest, "\n")
		return line
	}
	many := func(n int) (out string) {
		for i := range n {
			out += fmt.Sprintf("10.%d.0.0/16 ", 10+i)
		}
		return out
	}
	for name, c := range map[string]struct {
		says map[string]string
		port string
		want string
	}{
		"two networks":       {map[string]string{which: "shop back \n", subnet + "shop back": "172.19.0.0/16 fd00:1::/64 \n172.18.0.0/16 \n"}, "8443", "127.0.0.1 172.18.0.0/16 172.19.0.0/16 fd00:1::/64"},
		"that of the server": {map[string]string{which: "host \n", subnet + "host": "\n"}, "8443", "127.0.0.1"},
		"none":               {map[string]string{which: "\n"}, "8443", "127.0.0.1"},
		"nonsense":           {map[string]string{which: "shop \n", subnet + "shop": "0.0.0.0/0 172.18.0.1/16 <no 172.18.0.0/16 172.18.0.0/16\n"}, "8443", "127.0.0.1 172.18.0.0/16"},
		"not looked at":      {nil, "", ""},
		"too many":           {map[string]string{which: "shop \n", subnet + "shop": many(20)}, "8443", many(16) + "127.0.0.1"},
	} {
		s, _, err := add(t, c.says, c.port)
		p, known := s.place("shop.example.com")
		must(t, known)
		if err != nil || allowed(s) != c.want || !slices.IsSorted(p.Networks) {
			t.Errorf("%s: %q, %v", name, allowed(s), err)
		}
		must(t, s.List(t.Context(), &strings.Builder{}))
	}
	for name, says := range map[string]map[string]string{"nothing of the container": nil, "nothing of its network": {which: "shop \n"}} {
		if s, m, err := add(t, says, "8443"); err == nil || !strings.Contains(err.Error(), "Nothing was changed") || m.ran != nil {
			t.Errorf("Docker says %s: %v, %q", name, err, m.ran)
		} else if all, _, err := s.places(); err != nil || len(all) != 0 {
			t.Errorf("Docker says %s: %v, %v", name, all, err)
		}
	}

	// Made anew, it is in another one.
	s, m, err := add(t, map[string]string{which: "shop \n", subnet + "shop": "172.18.0.0/16 \n"}, "8443")
	must(t, err)
	m.says[subnet+"shop"] = "172.20.0.0/16 \n"
	must(t, s.Repair(t.Context(), &strings.Builder{}))
	p, err := s.place("shop.example.com")
	if err != nil || !slices.Equal(p.Networks, []string{"172.20.0.0/16"}) || allowed(s) != "127.0.0.1 172.20.0.0/16" {
		t.Errorf("%v, %v, %q", p, err, allowed(s))
	}
	// Without Docker, what is known stays, and the rest is put right.
	delete(m.says, which)
	must(t, os.Remove(s.at(config)))
	if err := s.Repair(t.Context(), &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "container web") || allowed(s) != "127.0.0.1 172.20.0.0/16" {
		t.Errorf("%v, %q", err, allowed(s))
	}
}

// Two people add a place at once, or somebody changes what systemd has.
func TestSystemdIsPutRight(t *testing.T) {
	a := newAuthorities(t)
	mail := a.issue(t, nil, "mail.example.com")
	s, m := newMachine(t)
	var out strings.Builder
	must(t, s.Repair(t.Context(), &out)) // nothing to do
	for _, name := range []string{"one", "two"} {
		write(t, s, "/etc/"+name+"/both.pem", mail.private()+mail.certificate(), 0o600)
	}
	// The second one is there before the first has answered its last question.
	second := s.run
	s.run = func(ctx context.Context, program string, args ...string) (string, error) {
		if s.run = second; true {
			if _, err := answer(t, s, "1", "/etc/two/both.pem", "none", "yes"); err != nil {
				t.Error(err)
			}
		}
		return second(ctx, program, args...)
	}
	m.running = []string{"mail.service"}
	said, err := answer(t, s, "1", "/etc/one/both.pem", "none", "yes")
	if err == nil || !strings.Contains(err.Error(), "is there already") {
		t.Errorf("two places of one name: %v\n%s", err, said)
	}
	_, err = answer(t, s, "1", "/etc/one/both.pem", "none", "yes")
	must(t, err)
	config := units + "/rootwell-deliver@.service.d/places.conf"
	unit, err := os.ReadFile(s.at(config))
	must(t, err)
	says(t, string(unit), "\nReadWritePaths=-/etc/one -/etc/two\n")
	must(t, s.List(t.Context(), &out))
	for _, c := range []struct {
		name   string
		change func()
	}{
		{"another folder", func() { write(t, s, config, strings.Replace(string(unit), "-/etc/two", "", 1), 0o644) }},
		{"no file", func() { must(t, os.Remove(s.at(config))) }},
		{"nobody listens", func() { m.silent = true }},
		{"a place by hand", func() {
			write(t, s, Places+"/three.json", place{Names: []string{"a"}, Certificate: "/etc/three/a.pem"}.written(), 0o644)
		}},
		{"no longer that place", func() { must(t, os.Remove(s.at(Places+"/three.json"))) }},
	} {
		name := c.name
		c.change()
		if err := s.List(t.Context(), &out); err == nil || !strings.Contains(err.Error(), "sudo /usr/local/sbin/rootwell-deliver repair") {
			t.Errorf("%s: %v", name, err)
		}
		m.silent = false
		if err := s.Repair(t.Context(), &out); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	m.refuses = "daemon-reload"
	if err := s.Repair(t.Context(), &out); err == nil {
		t.Error("systemd refuses, and it is said to be right")
	}
}
