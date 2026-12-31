package rootwell

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// goSays runs go as a release build does, for one of its targets.
func goSays(t *testing.T, target [2]string, args ...string) string {
	t.Helper()
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "GOOS="+target[0], "GOARCH="+target[1], "CGO_ENABLED=0", "GOWORK=off", "GOFLAGS=")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %v: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}

func file(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(content), "\r\n", "\n")
}

var legal = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|copyright|unlicense)`)

// legalFiles are the files of one folder that speak of its licence.
func legalFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && legal.MatchString(entry.Name()) && !strings.HasSuffix(entry.Name(), ".go") {
			names = append(names, entry.Name())
		}
	}
	return names
}

// What the programs of a release are built from and what they print are the
// same. The text of a Go module is the one that came with the version in use, so
// one that is added, or whose licence changes, is read by a person first.
func TestEveryPartHasItsLicence(t *testing.T) {
	// Each name, and where its text comes from.
	want := map[string]string{
		"Go, its runtime and standard library": filepath.Join(goSays(t, [2]string{"linux", "amd64"}, "env", "GOROOT"), "LICENSE"),
	}
	// The programs of each target of scripts/build.sh, and the browser's engine.
	built := map[[2]string][]string{
		{"linux", "amd64"}:   {"rootwell", "rootwell-deliver", "rootwell-probe", "rootwelld"},
		{"linux", "arm64"}:   {"rootwell", "rootwell-deliver", "rootwell-probe", "rootwelld"},
		{"darwin", "arm64"}:  {"rootwell", "rootwell-probe"},
		{"windows", "amd64"}: {"rootwell", "rootwell-probe"},
		{"js", "wasm"}:       {"rootwell-browser"},
	}
	commands, err := os.ReadDir("cmd")
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range commands {
		if !slices.Contains(append(built[[2]string{"linux", "amd64"}], "rootwell-browser"), command.Name()) {
			t.Errorf("nobody looks at what cmd/%s is built from", command.Name())
		}
	}
	const deps = "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Dir}}\t{{$.Dir}}{{end}}{{end}}"
	modules := 0
	for target, programs := range built {
		args := []string{"list", "-deps", "-f", deps}
		for _, program := range programs {
			args = append(args, "./cmd/"+program)
		}
		for line := range strings.Lines(goSays(t, target, args...)) {
			field := strings.Split(strings.TrimSpace(line), "\t")
			if len(field) != 3 {
				t.Fatalf("go list wrote %q", line)
			}
			own := legalFiles(t, field[1])
			if len(own) != 1 {
				t.Fatalf("%s carries %v, not one licence: read them, and ship each", field[0], own)
			}
			want[field[0]] = filepath.Join(field[1], own[0])
			modules++
			// Code copied into a module can bring a licence of its own.
			if nested := legalFiles(t, field[2]); field[2] != field[1] && len(nested) > 0 {
				t.Errorf("a package of %s carries %v of its own: read it, and ship it", field[0], nested)
			}
		}
	}
	if modules == 0 {
		t.Fatal("go list named no module, so this tries nothing")
	}

	printed, readme := Licences("development"), file(t, "docs/third-party/README.md")
	var names, files []string
	for _, part := range parts {
		names, files = append(names, part[0]), append(files, part[1])
		ours := file(t, "docs/third-party/"+part[1])
		if !strings.Contains(printed, "\n--- "+part[0]+"\n\n"+ours) || len(ours) < 500 {
			t.Errorf("the licence of %s is not printed whole", part[0])
		}
		its, module := want[part[0]]
		if module && ours != file(t, its) {
			t.Errorf("%s is not the licence that came with %s: read what changed", part[1], part[0])
		}
		if !module && !strings.Contains(part[0], " ") {
			t.Errorf("no program is built from %s", part[0])
		}
		if strings.Count(readme, "| "+part[0]+" | ") != 1 || strings.Count(readme, " | ["+part[1]+"]("+part[1]+") |\n") != 1 {
			t.Errorf("docs/third-party/README.md has no line for %s and its text", part[0])
		}
	}
	for name := range want {
		if !slices.Contains(names, name) {
			t.Errorf("Rootwell is built from %s, and its licence is not printed", name)
		}
	}
	if n := strings.Count(readme, "](") - strings.Count(readme, "](../"); n != len(parts) {
		t.Errorf("docs/third-party/README.md names %d texts, and Rootwell is built from %d parts", n, len(parts))
	}
	lying, err := filepath.Glob("docs/third-party/*.txt")
	if err != nil || len(lying) != len(parts) {
		t.Errorf("docs/third-party holds %d texts for %d parts: %v", len(lying), len(parts), err)
	}
	for _, path := range lying {
		if !slices.Contains(files, filepath.Base(path)) {
			t.Errorf("%s is the licence of nothing that is named", path)
		}
	}
}

func TestTheProgramsOwnLicenceComesFirst(t *testing.T) {
	own := file(t, "LICENSE")
	if !strings.Contains(own, "GNU AFFERO GENERAL PUBLIC LICENSE") {
		t.Fatal("LICENSE is not the AGPL")
	}
	for release, at := range map[string]string{
		"development": "https://github.com/denyfirst/rootwell",
		"v1.2.3":      "https://github.com/denyfirst/rootwell/tree/v1.2.3",
	} {
		if got := Licences(release); !strings.HasPrefix(got, "Rootwell is free software under the GNU Affero General Public License, version 3.\nIts source: "+at+"\n\n"+own+"\n") {
			t.Errorf("%s begins with %.200q", release, got)
		}
	}
	if got := text("nothing"); got != "missing: nothing\n" {
		t.Errorf("a text that is not built in is not said to be missing: %q", got)
	}
}
