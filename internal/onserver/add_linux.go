package onserver

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/handover"
)

const (
	nginx      = "/usr/sbin/nginx"
	haproxyCfg = "/etc/haproxy/haproxy.cfg"
	// made is where the files go of a website that has none.
	made = "/etc/ssl/rootwell"

	nginxUnit, haproxyUnit = "nginx.service", "haproxy.service"
)

// apache are the programs that say which files Apache reads, with their units: Debian
// and Ubuntu call it another name than the rest.
var apache = []struct{ program, unit, dir string }{
	{"/usr/sbin/apache2ctl", "apache2.service", "/etc/apache2"},
	{"/usr/sbin/apachectl", "httpd.service", "/etc/httpd"},
}

// ErrStopped is a person who changed their mind.
var ErrStopped = errors.New("nothing was changed")

// talk is a conversation in a terminal.
type talk struct {
	in  *bufio.Reader
	out io.Writer
}

func (t talk) say(format string, args ...any) { fmt.Fprintf(t.out, format, args...) }

// ask returns the answer to a question, without the spaces around it.
func (t talk) ask(question string) (string, error) {
	t.say("\n%s ", question)
	line, err := t.in.ReadString('\n')
	if err != nil && line == "" || len(line) > 4096 {
		t.say("\n")
		return "", ErrStopped
	}
	return strings.TrimSpace(line), nil
}

// found is a certificate that a program on this server uses.
type found struct {
	place
	is leafOf
}

// Add asks which files are to be kept up to date, and makes a place of them.
func (s *Server) Add(ctx context.Context, in io.Reader, out io.Writer) error {
	t := talk{bufio.NewReader(in), out}
	folder, err := s.folder(Folder)
	if err != nil {
		return errors.New("the Rootwell on this server cannot hand over certificates: " + Folder + " is not there, or not root's. Upgrade Rootwell first")
	}
	about, err := folder.Stat(".")
	_ = folder.Close()
	if err != nil || about.Mode().Perm()&0o007 != 0 {
		// Docker makes the folder so when it is missing. Whoever reaches it may hand over.
		return errors.New(Folder + " is open to everybody on this server. Run the install line of the release that runs here again, which puts it right")
	}
	if info, err := os.Lstat(s.at(Program)); err != nil || !info.Mode().IsRegular() || !s.ours(info) {
		return errors.New("this program has to be at " + Program + ", where install.sh puts it: systemd starts it from there")
	}
	have, _, err := s.places()
	if err != nil {
		return err
	}
	all, others := s.search(ctx, have)
	for _, line := range others {
		t.say("%s\n", line)
	}
	if len(all) > 0 {
		t.say("\nCertificates in use on this server:\n\n")
		for i, f := range all {
			t.say("  %d  %s, until %s\n     %s, %s\n", i+1, some(handover.Names(f.is.Leaf)), date(f.is.Leaf.NotAfter), f.program(), strings.Join(f.files(), " and "))
		}
		t.say("\n")
	} else {
		t.say("\nNo certificate that Rootwell could keep up to date was found by itself. There are two ways on:\n\n")
	}
	t.say("  %d  Files of another program\n  %d  A website that has no certificate yet\n", len(all)+1, len(all)+2)
	answer, err := t.ask("Which one is Rootwell to keep up to date? Type its number:")
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(answer)
	if err != nil || n < 1 || n > len(all)+2 {
		return errors.New("that is not one of the numbers. Nothing was changed")
	}
	var p found
	fresh := false
	switch {
	case n <= len(all):
		p = all[n-1]
	case n == len(all)+1:
		p, err = s.other(ctx, t)
	default:
		fresh = true
		p, err = s.website(ctx, t)
	}
	if err == nil && len(p.Names) == 0 {
		p.Names, err = t.names("The certificate there names no website. For which names is a new one to be? Type them with a space between:")
	}
	if err != nil {
		return err
	}
	if slices.ContainsFunc(have, func(h place) bool { return overlap(h, p.place) }) {
		return errors.New("these files are kept up to date already. Nothing was changed")
	}
	if p.Look == "" && p.reads() {
		if err := s.where(ctx, t, &p, fresh); err != nil {
			return err
		}
	}
	p.name = nameFor(p.Names[0], have)
	if !p.valid() {
		return errors.New("these files cannot be kept up to date from here. Nothing was changed")
	}
	return s.agree(ctx, t, p, fresh, have)
}

// agree says what will be done from then on, and does it after a yes.
func (s *Server) agree(ctx context.Context, t talk, p found, fresh bool, have []place) error {
	verb := "replaces"
	if fresh {
		verb = "makes, with a placeholder in them for now, and later replaces"
	}
	t.say("\nRootwell %s:\n\n", verb)
	for _, file := range p.files() {
		t.say("  %s\n", file)
	}
	t.say("\nIt does so only with a certificate for %s.\n", every(p.Names))
	is, err := s.state(ctx, p.place)
	switch {
	case !p.reads():
		t.say("No program is told of it: what reads the files has to notice by itself.\n")
	case err == nil && !is.reloads:
		t.say("Then it restarts %s, which cannot read new files while it runs: it is away for a moment.\n", p.program())
	default:
		t.say("Then it has %s read them, without a break.\n", p.program())
	}
	if p.Look == "" && p.reads() {
		t.say("It cannot see which certificate %s shows, and takes its word.\n", p.program())
	}
	answer, err := t.ask("Type yes to allow this:")
	if err != nil {
		return err
	}
	if !strings.EqualFold(answer, "yes") {
		return ErrStopped
	}
	if fresh {
		if err := s.placeholder(p.place); err != nil {
			return errors.New("the files could not be made: " + err.Error())
		}
	}
	if err := s.save(ctx, p.place, have); err != nil {
		return err
	}
	if fresh {
		t.say("\nThe files are there. Put this into the settings of the website:\n\n%s\nThen have it read them: sudo systemctl reload %s\n", lines(p.place), p.Unit)
	}
	if s.open4all(p.place) {
		t.say("\nEvery account on this server can read the key. If only root is to read it: sudo chmod o-r %s\n", p.files()[len(p.files())-1])
	}
	t.say("\nDone. Now open the certificate in Rootwell, choose “Put it on this server”, and pick: %s\n", p.name)
	return nil
}

// reads reports whether a program is to be told.
func (p place) reads() bool { return p.Unit != "" || p.Container != "" }

// search finds what the web servers that run here use. others are lines about what
// cannot be offered.
func (s *Server) search(ctx context.Context, have []place) (all []found, others []string) {
	offer := func(unit string, uses []use) {
		for _, u := range uses {
			p := place{Certificate: u.certificate, Key: u.key, Unit: unit}
			if !validFile(p.Certificate) || p.Key != "" && !validFile(p.Key) {
				continue
			}
			if u.chain != "" {
				others = append(others, apart(p, u.chain))
				continue
			}
			if at := slices.IndexFunc(have, func(h place) bool { return overlap(h, p) }); at >= 0 {
				others = append(others, "Kept up to date already: "+have[at].name)
				continue
			}
			if slices.ContainsFunc(all, func(f found) bool { return overlap(f.place, p) }) {
				continue
			}
			is, err := s.current(p)
			if err != nil {
				others = append(others, fmt.Sprintf("Left out: %s, which %s uses: %s.", strings.Join(p.files(), " and "), p.program(), why(err)))
				continue
			}
			p.Names = handover.Names(is.Leaf)
			if len(p.Names) > handover.MaxNames {
				continue
			}
			f := found{p, is}
			s.find(ctx, &f, "443")
			all = append(all, f)
		}
	}
	if s.runs(ctx, nginxUnit) {
		dump, _ := s.run(ctx, nginx, "-T")
		offer(nginxUnit, nginxUses(dump))
	}
	for _, a := range apache {
		if !s.runs(ctx, a.unit) {
			continue
		}
		dump, _ := s.run(ctx, a.program, "-t", "-D", "DUMP_INCLUDES")
		var uses []use
		for _, name := range apacheFiles(dump) {
			uses = append(uses, apacheUses(a.dir, s.text(name))...)
		}
		offer(a.unit, tidy(uses))
	}
	if s.runs(ctx, haproxyUnit) {
		var uses []use
		for _, u := range haproxyUses(s.text(haproxyCfg)) {
			entries, err := os.ReadDir(s.at(u.certificate))
			if err != nil { // a file
				uses = append(uses, u)
			}
			for _, entry := range entries {
				if name := entry.Name(); !strings.HasPrefix(name, ".") && !strings.HasSuffix(name, ".key") {
					uses = append(uses, use{certificate: path.Join(u.certificate, name)})
				}
			}
		}
		for i, u := range uses { // the key may be beside it
			if _, err := os.Stat(s.at(u.certificate + ".key")); err == nil {
				uses[i].key = u.certificate + ".key"
			}
		}
		offer(haproxyUnit, uses)
	}
	slices.Sort(others)
	return all, slices.Compact(others)
}

// apart says what to do where the settings name a file of its own for the certificates
// that lead to the root. Apache sends that one, whatever is in the certificate's.
func apart(p place, chain string) string {
	out := fmt.Sprintf("Left out: %s, which %s uses: its settings name one more file for the same website (SSLCertificateChainFile), and would go on with the old content of that one.",
		strings.Join(p.files(), " and "), p.program())
	if !validFile(chain) {
		return out
	}
	return out + fmt.Sprintf(" To have it all in one:\n     1. sudo sh -c '(echo; cat %s) >> %s'\n     2. Take the line SSLCertificateChainFile out of the settings.\n     3. sudo systemctl reload %s\n     4. Start this again.",
		chain, p.Certificate, p.Unit)
}

// runs reports whether the unit is at work here.
func (s *Server) runs(ctx context.Context, unit string) bool {
	is, err := s.state(ctx, place{Unit: unit})
	return err == nil && is.running
}

// text reads a file of settings, or gives nothing.
func (s *Server) text(name string) string {
	f, err := os.Open(s.at(name)) // #nosec G304 -- one that the web server itself names, for the person at the terminal
	if err != nil {
		return ""
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile))
	if err != nil {
		return ""
	}
	return string(data)
}

// overlap reports whether two places would replace the same file.
func overlap(a, b place) bool {
	return slices.ContainsFunc(a.files(), func(file string) bool { return slices.Contains(b.files(), file) })
}

// why says in words for a person why files cannot be a place.
func why(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "it is not there"
	case errors.Is(err, errLinks):
		return errLinks.Error() + ", and who made them keeps them up to date"
	}
	return err.Error()
}

// other asks for files that were not found by themselves.
func (s *Server) other(ctx context.Context, t talk) (found, error) {
	var f found
	ask := func(question string) (string, error) {
		file, err := t.ask(question)
		if err == nil && !validFile(file) {
			err = errors.New("that file cannot be kept up to date: give its whole path, in letters, digits and . _ - @ + =, outside of /home, /root, /run and /tmp")
		}
		return file, err
	}
	var err error
	if f.Certificate, err = ask("Which file is the certificate in? Type its whole path:"); err != nil {
		return f, err
	}
	if f.is, err = s.current(f.place); err != nil {
		if f.Key, err = ask("And its key?"); err != nil {
			return f, err
		}
		if f.is, err = s.current(f.place); err != nil {
			return f, errors.New("these files cannot be kept up to date: " + why(err))
		}
	}
	f.Names = handover.Names(f.is.Leaf)
	return f, s.which(ctx, t, &f.place)
}

// website asks for the names of a website that has no certificate.
func (s *Server) website(ctx context.Context, t talk) (found, error) {
	var f found
	var err error
	if f.Names, err = t.names("For which names is it? Type them with a space between, for example: shop.example.com www.shop.example.com"); err != nil {
		return f, err
	}
	var running []string
	for _, unit := range []string{nginxUnit, apache[0].unit, apache[1].unit, haproxyUnit} {
		if s.runs(ctx, unit) {
			running = append(running, unit)
		}
	}
	if len(running) == 1 {
		f.Unit = running[0]
	} else if err := s.which(ctx, t, &f.place); err != nil {
		return f, err
	}
	dir := path.Join(made, plainName(f.Names[0]))
	f.Certificate, f.Key = path.Join(dir, "fullchain.pem"), path.Join(dir, "privkey.pem")
	if f.Unit == haproxyUnit { // it takes both from one
		f.Certificate, f.Key = path.Join(dir, "website.pem"), ""
	}
	for _, file := range f.files() {
		if _, err := os.Lstat(s.at(file)); !errors.Is(err, fs.ErrNotExist) {
			return f, errors.New(file + " is there already. Nothing was changed")
		}
	}
	return f, nil
}

func (t talk) names(question string) ([]string, error) {
	answer, err := t.ask(question)
	if err != nil {
		return nil, err
	}
	names := strings.Fields(strings.ToLower(strings.ReplaceAll(answer, ",", " ")))
	if len(names) == 0 || len(names) > handover.MaxNames || slices.ContainsFunc(names, func(n string) bool { return !handover.ValidHost(n) }) {
		return nil, errors.New("those are not names of a website. Nothing was changed")
	}
	first := names[0]
	slices.Sort(names)
	names = slices.Compact(names)
	// The first one a person says is what they call it by.
	at := slices.Index(names, first)
	return append([]string{first}, slices.Delete(names, at, at+1)...), nil
}

// which asks for the program that reads the files.
func (s *Server) which(ctx context.Context, t talk, p *place) error {
	answer, err := t.ask("Which service reads these files? Type its name as systemctl shows it, for example postfix.\n" +
		"For a container type docker: and its name, for example docker:web. For none, type none:")
	if err != nil {
		return err
	}
	if answer == "none" {
		return nil
	}
	if name, ok := strings.CutPrefix(answer, "docker:"); ok {
		p.Container = name
	} else {
		p.Unit = strings.TrimSuffix(answer, ".service") + ".service"
	}
	if p.Unit != "" && !validUnit(p.Unit) || p.Container != "" && !validContainer(p.Container) || !p.reads() {
		return errors.New("that is not the name of a service. Nothing was changed")
	}
	if is, err := s.state(ctx, *p); err != nil || !is.known {
		return errors.New("this server has no " + p.program() + ". Nothing was changed")
	}
	return nil
}

// where asks where the program shows the certificate, so that it can be looked at.
func (s *Server) where(ctx context.Context, t talk, f *found, fresh bool) error {
	for {
		answer, err := t.ask("On which port does " + f.program() + " show it on this server, for example 443? Press Enter if none can be asked:")
		if err != nil || answer == "" {
			return err
		}
		if port, err := strconv.ParseUint(answer, 10, 16); err != nil || port == 0 {
			t.say("That is not the number of a port.\n")
			continue
		}
		if fresh { // nothing shows it yet
			f.Look, f.As = net.JoinHostPort("127.0.0.1", answer), asked(f.Names)
			return nil
		}
		if s.find(ctx, f, answer); f.Look != "" {
			return nil
		}
		t.say("Nothing on port %s shows this certificate.\n", answer)
	}
}

// asked is the name a website is asked for: the first one that is no wildcard, or one
// that a wildcard covers.
func asked(names []string) string {
	for _, name := range names {
		if !strings.HasPrefix(name, "*.") {
			return name
		}
	}
	return "rootwell" + strings.TrimPrefix(names[0], "*")
}

// find looks for the certificate of f on a port of this server.
func (s *Server) find(ctx context.Context, f *found, port string) {
	if len(f.Names) == 0 {
		return
	}
	hosts := []string{"127.0.0.1", "::1"}
	own, _ := net.InterfaceAddrs()
	for _, a := range own {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			hosts = append(hosts, n.IP.String())
		}
	}
	names := []string{asked(f.Names)}
	for _, name := range f.Names[:min(len(f.Names), 10)] {
		if !strings.HasPrefix(name, "*.") && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for _, host := range hosts {
		at := net.JoinHostPort(host, port)
		for _, name := range names {
			is, err := s.look(ctx, at, name)
			if err != nil {
				break // nobody is there
			}
			if is.leaf() == f.is.Fingerprint {
				if addr, err := netip.ParseAddrPort(at); err == nil {
					f.Look, f.As = addr.String(), name
					return
				}
			}
		}
	}
}

// plainName is name as the name of a file or a place.
func plainName(name string) string {
	return strings.ReplaceAll(strings.Replace(name, "*", "all", 1), "_", "-")
}

// nameFor is a name for a new place that none of have has.
func nameFor(name string, have []place) string {
	name = strings.Trim(plainName(name), "-.")
	name = name[:min(len(name), 90)]
	out := name
	for i := 2; slices.ContainsFunc(have, func(h place) bool { return h.name == out }); i++ {
		out = fmt.Sprintf("%s-%d", name, i)
	}
	return out
}

func date(t time.Time) string { return t.UTC().Format("2 January 2006") }

// some names the first of names, and every all of them.
func some(names []string) string {
	switch n := len(names); {
	case n == 0:
		return "a certificate without a name"
	case n > 3:
		return strings.Join(names[:3], ", ") + fmt.Sprintf(" and %d more", n-3)
	}
	return strings.Join(names, ", ")
}

func every(names []string) string {
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return names[0]
}

// lines are what the settings of a new website need.
func lines(p place) string {
	switch p.Unit {
	case nginxUnit:
		return fmt.Sprintf("  ssl_certificate     %s;\n  ssl_certificate_key %s;\n", p.Certificate, p.Key)
	case apache[0].unit, apache[1].unit:
		return fmt.Sprintf("  SSLEngine on\n  SSLCertificateFile    %s\n  SSLCertificateKeyFile %s\n", p.Certificate, p.Key)
	case haproxyUnit:
		return fmt.Sprintf("  bind :443 ssl crt %s\n", p.Certificate)
	}
	return fmt.Sprintf("  the certificate: %s\n  its key:         %s\n", p.Certificate, p.Key)
}

// open4all reports whether every account can read the file with the key of p.
func (s *Server) open4all(p place) bool {
	info, err := os.Lstat(s.at(p.files()[len(p.files())-1]))
	return err == nil && info.Mode().Perm()&0o004 != 0
}

// placeholder makes the files of a website that has none, so that its program starts
// with them. The certificate in them ended long ago, and any other is newer.
func (s *Server) placeholder(p place) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Placeholder until Rootwell puts a certificate here"},
		DNSNames: p.Names, NotBefore: time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2001, 1, 2, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	defer clear(raw)
	if err != nil {
		return err
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	private := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
	defer clear(private)
	if err := os.MkdirAll(s.at(path.Dir(p.Certificate)), 0o755); err != nil { // #nosec G301 -- /etc/ssl is open too; the key is not
		return err
	}
	folder, err := s.folder(path.Dir(p.Certificate))
	if err != nil {
		return err
	}
	defer folder.Close()
	if p.Key == "" {
		return writeNew(folder, path.Base(p.Certificate), append(certificate, private...), 0o600)
	}
	return errors.Join(writeNew(folder, path.Base(p.Key), private, 0o600), writeNew(folder, path.Base(p.Certificate), certificate, 0o644))
}

func writeNew(in *os.Root, name string, data []byte, mode fs.FileMode) error {
	f, err := in.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Chmod(mode), f.Sync(), f.Close())
}

// save keeps the place p beside those there are, and has systemd listen for Rootwell.
func (s *Server) save(ctx context.Context, p place, have []place) error {
	if err := os.MkdirAll(s.at(Places), 0o755); err != nil { // #nosec G301 -- it holds paths, and no secret
		return err
	}
	free, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer free()
	at := s.at(path.Join(Places, p.name+".json"))
	if _, err := os.Lstat(at); !errors.Is(err, fs.ErrNotExist) {
		return errors.New(at + " is there already. Nothing was changed")
	}
	if err := writeWhole(at, p.written(), 0o644); err != nil {
		return err
	}
	if err := s.arrange(ctx, append(slices.Clone(have), p)); err != nil {
		_ = errors.Join(os.Remove(at), s.arrange(ctx, have))
		return errors.New("systemd did not take it, so nothing is kept up to date: " + err.Error())
	}
	return nil
}

// List says which places there are, and what is in them.
func (s *Server) List(out io.Writer) error {
	t := talk{out: out}
	all, damaged, err := s.places()
	if err != nil {
		return err
	}
	if len(all) == 0 {
		t.say("Rootwell keeps nothing up to date on this server. This adds something: sudo rootwell-deliver add\n")
	}
	for _, p := range all {
		what := "its files cannot be used"
		is, err := s.current(p)
		switch {
		case err != nil:
			what += ": " + why(err)
		case is.Leaf.NotAfter.Year() == 2001:
			what = "a placeholder, until Rootwell puts a certificate there"
		default:
			what = "a certificate until " + date(is.Leaf.NotAfter)
		}
		t.say("%s\n  %s\n  %s\n", p.name, what, strings.Join(p.files(), " and "))
		if p.reads() {
			t.say("  read by %s\n", p.program())
		}
	}
	if damaged > 0 {
		return fmt.Errorf("%d more in %s cannot be used, and are left alone: rootwell-deliver did not make them, or somebody else than root can change them", damaged, Places)
	}
	return nil
}

// Remove forgets the place name. The files stay as they are; the older key beside
// them goes.
func (s *Server) Remove(ctx context.Context, name string, out io.Writer) error {
	if !handover.ValidName(name) {
		return errors.New("there is no place of that name")
	}
	free, err := s.lock(ctx)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return errors.New("there is no place of that name")
		}
		return err
	}
	defer free()
	p, err := s.place(name)
	if errors.Is(err, fs.ErrNotExist) {
		return errors.New("there is no place of that name")
	}
	if err == nil {
		if files, close, err := s.open(p); err == nil {
			if _, _, err := s.mend(files); err == nil {
				for _, f := range files {
					_ = errors.Join(f.remove(f.before()), f.remove(f.previous()))
				}
			}
			close()
		}
	}
	if err := os.Remove(s.at(path.Join(Places, name+".json"))); err != nil {
		return err
	}
	all, _, err := s.places()
	if err != nil {
		return err
	}
	if err := s.arrange(ctx, all); err != nil {
		return errors.New("it is kept up to date no more, but systemd did not take the change: " + err.Error())
	}
	t := talk{out: out}
	t.say("Rootwell keeps %s up to date no more. Its files stay as they are.\n", name)
	return nil
}
