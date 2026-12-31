// Package onserver puts certificates in their place on the server Rootwell runs on
// (ADR 0136).
//
// It is rootwell-deliver, which runs outside Rootwell's container as root, for one
// request at a time. What may be replaced, for which names, and which program reads it
// stands in files that only root can write. Rootwell says no more than which
// certificate goes to which of those places, and nothing it says is taken on trust.
package onserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"path"
	"slices"
	"strings"

	"github.com/denyfirst/rootwell/internal/handover"
)

// place is what root allows: the file NAME.json in the folder of the places.
type place struct {
	name string
	// Names are those a certificate must be for.
	Names []string `json:"names"`
	// Certificate and Key are the files that are replaced. Without Key, the first holds
	// both.
	Certificate string `json:"certificate"`
	Key         string `json:"key,omitempty"`
	// Unit is the service that reads them, and Container one that Docker runs instead.
	Unit      string `json:"unit,omitempty"`
	Container string `json:"container,omitempty"`
	// Look is where the program shows the certificate on this server, and As the name it
	// is asked for there.
	Look string `json:"look,omitempty"`
	As   string `json:"as,omitempty"`
}

var errPlace = errors.New("it is not a file that rootwell-deliver made")

// parsePlace reads the file of the place name.
func parsePlace(name string, data []byte) (place, error) {
	p := place{name: name}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil {
		return place{}, errPlace
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) || !p.valid() {
		return place{}, errPlace
	}
	return p, nil
}

func (p place) valid() bool {
	if !handover.ValidName(p.name) || len(p.Names) == 0 || len(p.Names) > handover.MaxNames ||
		slices.ContainsFunc(p.Names, func(n string) bool { return !handover.ValidHost(n) }) {
		return false
	}
	if !validFile(p.Certificate) || p.Key != "" && (!validFile(p.Key) || p.Key == p.Certificate) {
		return false
	}
	if p.Unit != "" && (p.Container != "" || !validUnit(p.Unit)) || p.Container != "" && !validContainer(p.Container) {
		return false
	}
	if p.Look == "" {
		return p.As == ""
	}
	at, err := netip.ParseAddrPort(p.Look)
	return err == nil && at.Port() != 0 && at.Addr().Zone() == "" && at.String() == p.Look && handover.ValidHost(p.As) && !strings.HasPrefix(p.As, "*")
}

// closed are folders whose files are never replaced. The first ones hold no files that
// stay, and rootwell-deliver does not see the others: they belong to people.
var closed = []string{"/proc", "/sys", "/dev", "/run", "/var/run", "/tmp", "/var/tmp", "/home", "/root", "/boot"}

// validFile reports whether file can be the path of one that is replaced. A name that
// begins with a dot is one of our own.
func validFile(file string) bool {
	if len(file) > 400 || !path.IsAbs(file) || path.Clean(file) != file || strings.HasPrefix(path.Base(file), ".") || path.Dir(file) == "/" {
		return false
	}
	if strings.ContainsFunc(file, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("/._@+=-", r)
	}) {
		return false
	}
	return !slices.ContainsFunc(closed, func(dir string) bool { return strings.HasPrefix(file, dir+"/") })
}

// validUnit reports whether unit is the name of a service, and nothing systemctl would
// take for an option or a pattern.
func validUnit(unit string) bool {
	name, ok := strings.CutSuffix(unit, ".service")
	return ok && name != "" && len(unit) <= 200 && name[0] != '-' && name[0] != '.' && !strings.ContainsFunc(name, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("_.@:-", r)
	})
}

// validContainer reports whether name is one Docker gives.
func validContainer(name string) bool {
	return name != "" && len(name) <= 200 && !strings.ContainsRune("_.-", rune(name[0])) && !strings.ContainsFunc(name, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("_.-", r)
	})
}

// written is p as its file holds it.
func (p place) written() string {
	data, _ := json.MarshalIndent(p, "", "  ") // it holds text alone, which cannot fail
	return string(data) + "\n"
}

func (p place) files() []string {
	if p.Key == "" {
		return []string{p.Certificate}
	}
	return []string{p.Certificate, p.Key}
}

// program is what a person calls the one that reads the files.
func (p place) program() string {
	if p.Container != "" {
		return "container " + p.Container
	}
	return strings.TrimSuffix(p.Unit, ".service")
}

// folders are those a place is written in.
func (p place) folders() []string {
	var out []string
	for _, file := range p.files() {
		if dir := path.Dir(file); !slices.Contains(out, dir) {
			out = append(out, dir)
		}
	}
	return out
}
