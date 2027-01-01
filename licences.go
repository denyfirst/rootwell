// Package rootwell holds the licence of Rootwell and those of what its
// programs are built from (ADR 0133). Each asks to come with every copy, so each
// program carries them all and prints them when asked for its licences.
package rootwell

import (
	"embed"
	"strings"
)

//go:embed LICENSE docs/third-party/*-LICENSE.txt
var texts embed.FS

const source = "https://github.com/denyfirst/rootwell"

// parts are what the programs, the pages and the image are built from besides
// Rootwell's own code: each name as docs/third-party/README.md has it, and the
// file there with its licence.
var parts = [][2]string{
	{"Go, its runtime and standard library", "go-LICENSE.txt"},
	{"golang.org/x/crypto", "golang-x-crypto-LICENSE.txt"},
	{"golang.org/x/net", "golang-x-net-LICENSE.txt"},
	{"golang.org/x/sys", "golang-x-sys-LICENSE.txt"},
	{"golang.org/x/term", "golang-x-term-LICENSE.txt"},
	{"go.etcd.io/bbolt", "bbolt-LICENSE.txt"},
	{"github.com/youmark/pkcs8", "youmark-pkcs8-LICENSE.txt"},
	{"software.sslmate.com/src/go-pkcs12", "go-pkcs12-LICENSE.txt"},
	{"QR Code generator, by Project Nayuki, whose steps internal/qrcode follows", "nayuki-qrcodegen-LICENSE.txt"},
	{"Schibsted Grotesk, the typeface of the pages", "schibsted-grotesk-LICENSE.txt"},
	{"SecLists, its list of common passwords", "seclists-LICENSE.txt"},
	{"CCADB, Mozilla's list of public roots", "ccadb-LICENSE.txt"},
}

// Licences is Rootwell's own licence, with where the source of this release is,
// and then the text of each other one.
func Licences(release string) string {
	at := source
	if strings.HasPrefix(release, "v") {
		at += "/tree/" + release
	}
	var out strings.Builder
	out.WriteString("Rootwell is free software under the GNU Affero General Public License, version 3.\n" +
		"Its source: " + at + "\n\n" + text("LICENSE") +
		"\nIt is built from what follows, each under a licence of its own.\n")
	for _, part := range parts {
		out.WriteString("\n--- " + part[0] + "\n\n" + text("docs/third-party/"+part[1]))
	}
	return out.String()
}

// text is a file built in above. One that is not there is a fault of the build,
// which TestEveryPartHasItsLicence finds.
func text(name string) string {
	content, err := texts.ReadFile(name)
	if err != nil {
		return "missing: " + name + "\n"
	}
	return string(content)
}
