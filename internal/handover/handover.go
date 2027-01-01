// Package handover is what Rootwell and rootwell-deliver, the program beside it on the
// server, say to each other (ADR 0136).
//
// Rootwell runs in a container that sees nothing of the server. It hands a certificate
// to a program that runs outside it as root, over one socket: one request on a
// connection, and one answer. Rootwell names a place that root made, and never a path,
// a program or a command.
package handover

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/publicinventory"
)

const (
	// Version is the form of what is said. A release brings both sides, so another one
	// means that an upgrade is not finished.
	Version = 1
	// MaxRequest and MaxAnswer bound what each side reads.
	MaxRequest = 512 << 10
	MaxAnswer  = 512 << 10
	// MaxChain is how many certificates are handed over at once, and MaxNames how many
	// names a place may have.
	MaxChain = 8
	MaxNames = 100
	// MaxPlaces is how many places there are at most, and MaxWas how many certificates may
	// be named that were there before.
	MaxPlaces = 200
	MaxWas    = 10
)

// What a request asks for.
const (
	// List asks which places there are.
	List = "list"
	// Put asks to put a certificate into one of them.
	Put = "put"
)

// ErrMalformed refuses what is not a request, or not an answer.
var ErrMalformed = errors.New("what the other side said cannot be used")

// Request is what Rootwell asks.
type Request struct {
	Version int    `json:"version"`
	Do      string `json:"do"`
	Place   string `json:"place,omitempty"`
	// Chain is the certificate and those that lead to its root, each signed by the next.
	Chain [][]byte `json:"chain,omitempty"`
	Key   []byte   `json:"key,omitempty"` // PKCS #8
	// Was are the certificates Rootwell may have put there before, by their fingerprints.
	// With any other one there nothing is changed. Without Was, whatever is there is
	// replaced.
	Was []string `json:"was,omitempty"`
}

// Answer is what comes back.
type Answer struct {
	Version int    `json:"version"`
	Result  Result `json:"result"`
	// Places are all there are, for List.
	Places []Place `json:"places,omitempty"`
}

// Place is where a certificate can be put.
type Place struct {
	Name string `json:"name"`
	// Names are those a certificate must be for.
	Names []string `json:"names"`
	// Files are the ones that are replaced, and Program what reads them, or "".
	Files   []string `json:"files"`
	Program string   `json:"program,omitempty"`
	// Looks says that the program can be asked which certificate it shows.
	Looks bool `json:"looks,omitempty"`
	// Certificate is the one that is there, by its fingerprint, and Ends its end. Both
	// are missing when the files cannot be used.
	Certificate string    `json:"certificate,omitempty"`
	Ends        time.Time `json:"ends,omitzero"`
}

// Result is what came of a request.
type Result string

const (
	// Listed answers List.
	Listed Result = "listed"
	// Shown is a certificate the program shows.
	Shown Result = "shown"
	// Placed is one that is in place, where nobody can look at what the program shows.
	Placed Result = "placed"

	// These are in place too, but not in use, or not everywhere.

	// Unseen is one the program does not show.
	Unseen Result = "unseen"
	// Partly is one the first program took, and another that reads the same files did not.
	Partly Result = "partly"
	// Stopped is one whose program does not run.
	Stopped Result = "stopped"

	// Nothing changed with these.

	// NoPlace is a place that is not there.
	NoPlace Result = "no-place"
	// OtherNames is a certificate that is not for every name of the place.
	OtherNames Result = "names"
	// NotNow is one that is not valid today.
	NotNow Result = "dates"
	// Older is one that was issued before the one that is there.
	Older Result = "older"
	// Changed is a place where somebody put another certificate since.
	Changed Result = "changed"
	// Unfit is one that cannot be used, or whose key is another.
	Unfit Result = "unfit"
	// NoFiles are files to replace that are not there, or not safe to replace.
	NoFiles Result = "files"
	// NotWritten is a disk that did not take them.
	NotWritten Result = "disk"
	// Busy is a program that is at work for another request.
	Busy Result = "busy"

	// With these the certificate before is back.

	// Refused is one the program did not take. It goes on with the one before.
	Refused Result = "refused"
	// Silent is one with which the program did not start, or no longer answered.
	Silent Result = "silent"
	// Alone is one the program showed without those that lead to its root, though they are
	// in its file. It stays where the one before is no longer valid or was not shown, and
	// where it was there already.
	Alone Result = "alone"
	// Down is a program that did not come back with the one before either.
	Down Result = "down"

	// Misunderstood is a request that is none, or of another version.
	Misunderstood Result = "request"
)

var results = []Result{Listed, Shown, Placed, Unseen, Partly, Stopped, NoPlace, OtherNames, NotNow, Older, Changed, Unfit, NoFiles, NotWritten,
	Busy, Refused, Silent, Alone, Down, Misunderstood}

// Known reports whether r is one of the results there are.
func (r Result) Known() bool { return slices.Contains(results, r) }

// ValidName reports whether name can be that of a place: small letters, digits, dots
// and hyphens. It is also the name of a file.
func ValidName(name string) bool {
	return len(name) <= 100 && name != "" && !strings.HasPrefix(name, ".") && !strings.HasPrefix(name, "-") && !strings.Contains(name, "..") &&
		!strings.ContainsFunc(name, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.' && r != '-' })
}

// ValidHost reports whether name can be asked for in a certificate, "*." before it
// for a wildcard: a DNS name in small letters, also one without a dot.
func ValidHost(name string) bool {
	name = strings.TrimPrefix(name, "*.")
	if name == "" || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.ContainsFunc(label, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' }) {
			return false
		}
	}
	return true
}

// Names are the DNS names of c that a place can have, sorted.
func Names(c *x509.Certificate) []string {
	var out []string
	for _, name := range c.DNSNames {
		if name = strings.ToLower(name); ValidHost(name) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Covers reports whether c is for every one of names. One with "*." has to be in it
// as it is.
func Covers(c *x509.Certificate, names []string) bool {
	own := Names(c)
	return !slices.ContainsFunc(names, func(name string) bool {
		if slices.Contains(own, name) {
			return false
		}
		_, parent, ok := strings.Cut(name, ".")
		return !ok || !slices.Contains(own, "*."+parent)
	})
}

func (r Request) valid() bool {
	if r.Version != Version {
		return false
	}
	switch r.Do {
	case List:
		return r.Place == "" && len(r.Chain) == 0 && len(r.Key) == 0 && len(r.Was) == 0
	case Put:
		return ValidName(r.Place) && len(r.Chain) > 0 && len(r.Chain) <= MaxChain && len(r.Key) > 0 &&
			len(r.Was) <= MaxWas && !slices.ContainsFunc(r.Was, func(f string) bool { return !publicinventory.ValidFingerprint(f) }) &&
			!slices.ContainsFunc(r.Chain, func(der []byte) bool { return len(der) == 0 })
	}
	return false
}

func (p Place) valid() bool {
	return ValidName(p.Name) && len(p.Names) > 0 && len(p.Names) <= MaxNames && len(p.Files) > 0 && len(p.Files) <= 2 &&
		!slices.ContainsFunc(p.Names, func(n string) bool { return !ValidHost(n) }) &&
		!slices.ContainsFunc(append(slices.Clone(p.Files), p.Program), func(s string) bool { return !printed(s) }) &&
		(p.Certificate == "") == p.Ends.IsZero() && (p.Certificate == "" || publicinventory.ValidFingerprint(p.Certificate))
}

// printed reports whether a page may show s as it is.
func printed(s string) bool {
	return len(s) <= 512 && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' })
}

func (a Answer) valid(asked string) bool {
	if a.Version != Version || !a.Result.Known() || len(a.Places) > MaxPlaces {
		return false
	}
	if a.Result == Listed && asked != List || a.Result != Listed && len(a.Places) > 0 {
		return false
	}
	for i, p := range a.Places {
		if !p.valid() || i > 0 && a.Places[i-1].Name >= p.Name {
			return false
		}
	}
	return true
}

// ReadRequest reads one request, to its end.
func ReadRequest(r io.Reader) (Request, error) {
	var q Request
	if err := read(r, MaxRequest, &q); err != nil || !q.valid() {
		clear(q.Key)
		return Request{}, ErrMalformed
	}
	return q, nil
}

// WriteAnswer writes a, as an answer of this version.
func WriteAnswer(w io.Writer, a Answer) error {
	a.Version = Version
	return write(w, a)
}

// read reads one value, to the end and at most most bytes of it. A field it does not
// know could mean something, so it is refused.
func read(r io.Reader, most int64, v any) error {
	data, err := io.ReadAll(io.LimitReader(r, most+1))
	defer clear(data)
	if err != nil || int64(len(data)) > most {
		return ErrMalformed
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return ErrMalformed
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) { // something more
		return ErrMalformed
	}
	return nil
}

func write(w io.Writer, v any) error {
	data, err := json.Marshal(v) // #nosec G117 -- a key goes to the program that installs it, over its own socket.
	defer clear(data)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}
