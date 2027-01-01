package onserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/denyfirst/rootwell/internal/handover"
)

const (
	// Places is the folder with one file for each place.
	Places = "/etc/rootwell/delivery"
	// Folder is where the socket is. It is what Rootwell's container is given.
	Folder = "/srv/rootwell/delivery"

	maxPlaceFile = 64 << 10
	maxFile      = 1 << 20
)

// Server is the server whose files are replaced.
type Server struct {
	// base is where its files begin, and owner who may write them: "/" and root, but
	// for tests.
	base  string
	owner uint32
	now   func() time.Time
	run   func(ctx context.Context, program string, args ...string) (string, error)
	look  func(ctx context.Context, at, as string) (shown, error)
	waits waits
	// signal has a process read its files anew, as long as still says it is the right one.
	signal func(process int, still func() bool) error
	// log takes what went wrong, for who looks after the server.
	log io.Writer
	// deaf keeps a key pressed in the terminal from ending a change half way.
	deaf func()
	// cut is called between two steps that change a file. Tests switch the server off
	// there.
	cut func()
}

// waits are the times a program is given.
type waits struct {
	tell    time.Duration // to read its files
	show    time.Duration // to show the new certificate after that
	between time.Duration // between two looks
	lock    time.Duration // for another request to end
	read    time.Duration // for a request to come, and for an answer to go
}

// New is the server this program runs on.
func New() *Server {
	return &Server{base: "/", now: time.Now, run: run, look: look, signal: hangUp, log: os.Stderr, cut: func() {},
		deaf:  func() { signal.Ignore(os.Interrupt, syscall.SIGTERM, syscall.SIGHUP) },
		waits: waits{tell: time.Minute, show: 30 * time.Second, between: 500 * time.Millisecond, lock: 20 * time.Second, read: 30 * time.Second}}
}

var (
	errUnsafe = errors.New("somebody else than root can change them, or the way to them")
	errLinks  = errors.New("they are links, as Certbot makes them")
)

func (s *Server) at(file string) string { return filepath.Join(s.base, file) }

// folder opens a folder on the server in which nobody but root can put anything. Each
// part of its path is looked at: who can change one of them decides where it leads.
func (s *Server) folder(dir string) (*os.Root, error) {
	at := s.base
	for _, part := range append([]string{""}, strings.Split(strings.Trim(dir, "/"), "/")...) {
		at = filepath.Join(at, part)
		info, err := os.Lstat(at)
		switch {
		case err != nil:
			return nil, err
		case info.Mode()&fs.ModeSymlink != 0:
			return nil, errLinks
		case !info.IsDir() || !s.ours(info):
			return nil, errUnsafe
		}
	}
	return os.OpenRoot(at)
}

// ours reports whether only root can change what info is of.
func (s *Server) ours(info fs.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == s.owner || stat.Uid == 0) && info.Mode().Perm()&0o022 == 0
}

// file is one that is replaced, and the folder it is in.
type file struct {
	in   *os.Root
	dir  string
	name string
}

func (f file) fresh() string    { return "." + f.name + ".rootwell-new" }
func (f file) previous() string { return "." + f.name + ".rootwell-previous" }

// before is the file that was there, until the program took the new one.
func (f file) before() string { return "." + f.name + ".rootwell-before" }

// open opens the folders of the files of p, the certificate's first. close ends that.
func (s *Server) open(p place) (files []file, close func(), err error) {
	close = func() {
		for _, f := range files {
			_ = f.in.Close()
		}
	}
	for _, name := range p.files() {
		in, err := s.folder(path.Dir(name))
		if err != nil {
			close()
			return nil, nil, err
		}
		files = append(files, file{in: in, dir: s.at(path.Dir(name)), name: path.Base(name)})
	}
	return files, close, nil
}

// content reads one file that has to be a file and no link.
func (f file) content(name string) ([]byte, error) {
	info, err := f.in.Lstat(name)
	switch {
	case err != nil:
		return nil, err
	case info.Mode()&fs.ModeSymlink != 0:
		return nil, errLinks
	case !info.Mode().IsRegular() || info.Size() > maxFile:
		return nil, errNoPair
	case info.Mode().Perm()&0o002 != 0:
		return nil, errUnsafe
	}
	data, err := f.in.ReadFile(name)
	if err == nil && len(data) > maxFile {
		err = errNoPair
	}
	return data, err
}

// load reads the names given, one of each file, as a certificate and its key.
func load(files []file, names ...string) (leafOf, error) {
	data := make([][]byte, len(files))
	defer func() {
		for _, d := range data {
			clear(d)
		}
	}()
	for i, f := range files {
		var err error
		if data[i], err = f.content(names[i]); err != nil {
			return leafOf{}, err
		}
	}
	return readPair(data...)
}

// mend leaves the files of a place as a certificate and its own key, and returns the
// certificate. A server that was switched off, or a disk that was full, may have left
// one of the new files beside one of the old. What was begun is then finished, or taken
// back. untried says that the program was not seen to take the certificate that is
// there, and that the one before is still kept for that.
func (s *Server) mend(files []file) (is leafOf, untried bool, err error) {
	if is, err = load(files, names(files, file.current)...); err != nil && len(files) == 2 {
		c, k := files[0], files[1]
		for _, way := range []struct {
			certificate, key string
			f                file
			from             string
		}{
			{c.fresh(), k.name, c, c.fresh()},   // stopped between the two new ones
			{c.before(), k.name, c, c.before()}, // stopped between the two that came back
			{c.name, k.before(), k, k.before()}, // the new certificate is lost
		} {
			half, halfErr := load(files, way.certificate, way.key)
			if halfErr != nil {
				continue
			}
			if err := s.rename(way.f, way.from, way.f.name); err != nil {
				return leafOf{}, false, err
			}
			is, err = half, nil
			break
		}
	}
	if err != nil {
		return leafOf{}, false, err
	}
	kept := 0
	for _, f := range files {
		if err := f.remove(f.fresh()); err != nil {
			return leafOf{}, false, err
		}
		was, err := f.in.Lstat(f.before())
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		now, nowErr := f.in.Lstat(f.name)
		if err := errors.Join(err, nowErr); err != nil {
			return leafOf{}, false, err
		}
		if !was.Mode().IsRegular() {
			return leafOf{}, false, errNoPair
		}
		if os.SameFile(was, now) { // it was not replaced yet
			if err := f.remove(f.before()); err != nil {
				return leafOf{}, false, err
			}
			continue
		}
		kept++
	}
	if kept > 0 && kept < len(files) { // the others are kept as previous already
		return is, false, s.accept(files)
	}
	return is, kept > 0, nil
}

func (f file) current() string { return f.name }

func names(files []file, which func(file) string) []string {
	out := make([]string, len(files))
	for i, f := range files {
		out[i] = which(f)
	}
	return out
}

// remove takes a file away that may not be there.
func (f file) remove(name string) error {
	if err := f.in.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// rename puts from in the place of to, and has the disk keep it.
func (s *Server) rename(f file, from, to string) error {
	if err := f.in.Rename(from, to); err != nil {
		return err
	}
	s.cut()
	return f.settle()
}

// settle has the disk keep the names in the folder of f.
func (f file) settle() error {
	dir, err := f.in.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// replace puts content, one for each of files, in their place. The ones that are there
// are kept until accept or back. Whatever happens on the way, mend leaves a certificate
// with its key.
func (s *Server) replace(files []file, content ...[]byte) error {
	for i, f := range files {
		if err := s.write(f, content[i]); err != nil {
			return err
		}
	}
	for _, f := range files {
		if err := f.in.Link(f.name, f.before()); err != nil {
			return err
		}
		s.cut()
		if err := f.settle(); err != nil {
			return err
		}
	}
	// The key first: a new certificate that is still beside the old one can then be put
	// in place at the next start.
	for _, f := range slices.Backward(files) {
		if err := s.rename(f, f.fresh(), f.name); err != nil {
			return err
		}
	}
	return nil
}

// accept keeps the files before as previous: the program took the new ones.
func (s *Server) accept(files []file) error {
	for _, f := range files {
		if err := s.rename(f, f.before(), f.previous()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// back puts the files before in their place again.
func (s *Server) back(files []file) error {
	for _, f := range slices.Backward(files) {
		if err := s.rename(f, f.before(), f.name); err != nil {
			return err
		}
	}
	return nil
}

// write writes data beside f, with its owner, group, rights and access list.
func (s *Server) write(f file, data []byte) error {
	info, err := f.in.Lstat(f.name)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errUnsafe
	}
	if err := f.remove(f.fresh()); err != nil {
		return err
	}
	out, err := f.in.OpenFile(f.fresh(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	s.cut()
	_, err = out.Write(data)
	s.cut()
	err = errors.Join(err, out.Chown(int(stat.Uid), int(stat.Gid)),
		copyRights(filepath.Join(f.dir, f.name), filepath.Join(f.dir, f.fresh()), info.Mode().Perm()), out.Sync(), out.Close())
	s.cut()
	return err
}

const accessList = "system.posix_acl_access"

// copyRights gives to the rights of from, which are mode, or its access list, where it
// has one. Nobody reads the file on the way who could not read from.
func copyRights(from, to string, mode fs.FileMode) error {
	none := func(err error) bool { return errors.Is(err, syscall.ENODATA) || errors.Is(err, syscall.ENOTSUP) }
	size, err := syscall.Getxattr(from, accessList, nil)
	if err != nil && !none(err) {
		return err
	}
	if err != nil || size == 0 {
		// The folder may have given it a list of its own, which the rights would open.
		if err := syscall.Removexattr(to, accessList); err != nil && !none(err) {
			return err
		}
		return os.Chmod(to, mode)
	}
	list := make([]byte, size)
	n, err := syscall.Getxattr(from, accessList, list)
	if err != nil {
		return err
	}
	return syscall.Setxattr(to, accessList, list[:n], 0) // the rights are in it
}

// lockFile is beside the places. Whoever can open a file can hold it, so only root can.
const lockFile = ".lock"

// lock keeps two requests from changing the same files. The file is made with the first
// place, and is only read later, where nothing but the folders of the places is writable.
func (s *Server) lock(ctx context.Context) (free func(), err error) {
	root, err := s.folder(Places)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, err := root.OpenFile(lockFile, os.O_RDONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	until := time.Now().Add(s.waits.lock)
	for {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) // #nosec G115 -- a file's number is small
		if err == nil {
			return func() { _ = file.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) || time.Now().After(until) || ctx.Err() != nil {
			_ = file.Close()
			return nil, errBusy
		}
		time.Sleep(s.waits.between)
	}
}

// problem writes down what went wrong at the place name.
func (s *Server) problem(name string, err error) {
	if err != nil {
		_, _ = fmt.Fprintf(s.log, "%s: %v\n", name, err)
	}
}

var errBusy = errors.New("another request is at work")

// places reads every place. One whose file cannot be used is left out, and named.
func (s *Server) places() (all []place, damaged []string, err error) {
	root, err := s.folder(Places)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, nil, err
	}
	for _, entry := range entries { // sorted by name
		name, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !handover.ValidName(name) {
			continue
		}
		p, err := s.placeIn(root, name)
		if err != nil || len(all) == handover.MaxPlaces {
			damaged = append(damaged, name)
			continue
		}
		all = append(all, p)
	}
	slices.SortFunc(all, func(a, b place) int { return strings.Compare(a.name, b.name) })
	return all, damaged, nil
}

func (s *Server) placeIn(root *os.Root, name string) (place, error) {
	info, err := root.Lstat(name + ".json")
	if err != nil {
		return place{}, err
	}
	if !info.Mode().IsRegular() || !s.ours(info) || info.Size() > maxPlaceFile {
		return place{}, errPlace
	}
	data, err := root.ReadFile(name + ".json")
	if err != nil {
		return place{}, err
	}
	return parsePlace(name, data)
}

// place reads one place.
func (s *Server) place(name string) (place, error) {
	root, err := s.folder(Places)
	if err != nil {
		return place{}, err
	}
	defer root.Close()
	return s.placeIn(root, name)
}
