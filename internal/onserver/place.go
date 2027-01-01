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
	// Also are other programs that read the same files: a service, or docker: and the name
	// of a container.
	Also []string `json:"also,omitempty"`
	// Look is where the program shows the certificate on this server, and As the name it
	// is asked for there.
	Look string `json:"look,omitempty"`
	As   string `json:"as,omitempty"`
	// Networks are those of the container. Docker sends what goes to an address of the
	// server on to one of them.
	Networks []string `json:"networks,omitempty"`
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
	p.Also, p.Networks = append([]string(nil), p.Also...), append([]string(nil), p.Networks...) // an empty list is none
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
	all := p.programs()
	if len(p.Also) > 0 && !p.reads() || len(all) > maxPrograms || len(slices.Compact(slices.Sorted(slices.Values(all)))) != len(all) ||
		slices.ContainsFunc(p.others(), func(o place) bool {
			return o.Container == "" && !validUnit(o.Unit) || o.Container != "" && !validContainer(o.Container)
		}) {
		return false
	}
	if len(p.Networks) > 0 && (p.Container == "" || p.Look == "") || len(p.Networks) > maxNetworks || slices.ContainsFunc(p.Networks, func(n string) bool { return !validNetwork(n) }) {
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

// maxNetworks is how many the container of a place may be in.
const maxNetworks = 16

// validNetwork reports whether n is a network as Docker writes it, and not a large part
// of the internet.
func validNetwork(n string) bool {
	p, err := netip.ParsePrefix(n)
	return err == nil && p.Masked().String() == n && p.Bits() >= 8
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

// maxPrograms is how many may read the files of a place.
const maxPrograms = 6

// reads reports whether a program is to be told.
func (p place) reads() bool { return p.Unit != "" || p.Container != "" }

// others are the programs in Also, each as the one of a place.
func (p place) others() []place {
	out := make([]place, len(p.Also))
	for i, name := range p.Also {
		if container, ok := strings.CutPrefix(name, inDocker); ok {
			out[i].Container = container
		} else {
			out[i].Unit = name
		}
	}
	return out
}

const inDocker = "docker:"

// called is what Also has for the program of p.
func (p place) called() string {
	if p.Container != "" {
		return inDocker + p.Container
	}
	return p.Unit
}

// programs are all that read the files, as Also has them.
func (p place) programs() []string {
	if !p.reads() {
		return nil
	}
	return append([]string{p.called()}, p.Also...)
}

// program is what a person calls the one that reads the files.
func (p place) program() string {
	if p.Container != "" {
		return "container " + p.Container
	}
	return strings.TrimSuffix(p.Unit, ".service")
}

// every names all of names, of which there is one at least.
func every(names []string) string {
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return names[0]
}

// readers are what a person calls all of them.
func (p place) readers() string {
	all := []string{p.program()}
	for _, o := range p.others() {
		all = append(all, o.program())
	}
	return every(all)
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
