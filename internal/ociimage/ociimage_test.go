package ociimage

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func testAssets() []File {
	return []File{
		{Name: "rootwell.css", Data: []byte("body{}")},
		{Name: "rootwell.wasm", Data: []byte("the browser engine")},
	}
}

func images(tag string) []Image {
	return []Image{
		Rootwell(tag, "amd64", []byte("rootwelld for amd64"), []byte("rootwell-deliver for amd64"), testAssets(), []byte("roots")),
		Rootwell(tag, "arm64", []byte("rootwelld for arm64"), []byte("rootwell-deliver for arm64"), testAssets(), []byte("roots")),
	}
}

func build(t *testing.T, imgs []Image) *Layout {
	t.Helper()
	l, err := Build(imgs, map[string]string{"org.opencontainers.image.version": "v9.9.9"})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func archive(t *testing.T, l *Layout) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := l.WriteTar(&buf, Repository+":v9.9.9"); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// layerEntries reads one manifest's layer: every entry's header and data.
func layerEntries(t *testing.T, l *Layout, m Descriptor) ([]*tar.Header, map[string][]byte) {
	t.Helper()
	contents, err := l.Contents(m)
	if err != nil {
		t.Fatal(err)
	}
	if len(contents) != 2 {
		t.Fatalf("the %s image has %d layers, want one", m.Platform.Architecture, len(contents)-1)
	}
	zr, err := gzip.NewReader(bytes.NewReader(l.Blobs[contents[1].Digest]))
	if err != nil {
		t.Fatal(err)
	}
	var headers []*tar.Header
	data := map[string][]byte{}
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		headers = append(headers, hdr)
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		data[hdr.Name] = b
	}
	return headers, data
}

// The same files make the same image, to the byte, whatever order they are
// handed over in. This is the property the release's signature rests on: the
// maintainer rebuilds the image and signs only if the digest matches the one
// the workflow built and pushed.
func TestTheSameFilesMakeTheSameImage(t *testing.T) {
	a := build(t, images("v9.9.9"))

	reversed := images("v9.9.9")
	reversed[0], reversed[1] = reversed[1], reversed[0]
	files := reversed[0].Files
	for i, j := 0, len(files)-1; i < j; i, j = i+1, j-1 {
		files[i], files[j] = files[j], files[i]
	}
	b := build(t, reversed)

	if a.Index.Digest != b.Index.Digest {
		t.Errorf("one set of files made two images: %s and %s", a.Index.Digest, b.Index.Digest)
	}
	if !bytes.Equal(archive(t, a), archive(t, b)) {
		t.Error("one image was written as two different archives")
	}

	// And different files make a different image, or the digest would pin
	// nothing: the service, a page, or the roots.
	for name, change := range map[string]func([]Image){
		"rootwelld": func(imgs []Image) { imgs[1].Files[0].Data = []byte("a different rootwelld") },
		"the roots": func(imgs []Image) { imgs[0].Files[1].Data = []byte("other roots") },
		"a page":    func(imgs []Image) { imgs[0].Files[2].Data = []byte("body{color:red}") },
	} {
		other := images("v9.9.9")
		change(other)
		if build(t, other).Index.Digest == a.Index.Digest {
			t.Errorf("a different %s made the same digest", name)
		}
	}
}

// Nothing in the image records when it was built: no time in the layer, in
// its compression, or in the configuration. A time is the one thing two
// honest builds of the same bytes would disagree on.
func TestTheImageRecordsNoTime(t *testing.T) {
	l := build(t, images("v9.9.9"))
	manifests, err := l.Manifests()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range manifests {
		contents, err := l.Contents(m)
		if err != nil {
			t.Fatal(err)
		}
		config, layer := l.Blobs[contents[0].Digest], l.Blobs[contents[1].Digest]

		if strings.Contains(string(config), `"created"`) || strings.Contains(string(config), `"history"`) {
			t.Errorf("the configuration records a time: %s", config)
		}

		zr, err := gzip.NewReader(bytes.NewReader(layer))
		if err != nil {
			t.Fatal(err)
		}
		if !zr.ModTime.IsZero() || zr.Name != "" {
			t.Errorf("the layer's compression records a name or a time: %q %v", zr.Name, zr.ModTime)
		}
		headers, _ := layerEntries(t, l, m)
		for _, hdr := range headers {
			if !hdr.ModTime.Equal(epoch) {
				t.Errorf("%s carries the time %v", hdr.Name, hdr.ModTime)
			}
		}
	}
}

// The image is the service, its pages, the public roots and the program that
// install.sh takes out of it for the server, and nothing else: no base system,
// no shell. Everything is owned by root and writable by nobody; only the two
// programs can be run.
func TestTheImageIsTheServiceItsPagesAndTheRootsAndNothingElse(t *testing.T) {
	l := build(t, images("v9.9.9"))
	manifests, err := l.Manifests()
	if err != nil {
		t.Fatal(err)
	}
	if len(manifests) != 2 || manifests[0].Platform.Architecture != "amd64" || manifests[1].Platform.Architecture != "arm64" {
		t.Fatalf("the index does not name one image for each server processor: %+v", manifests)
	}
	want := "assets/ assets/rootwell.css assets/rootwell.wasm etc/ etc/ssl/ etc/ssl/certs/ etc/ssl/certs/ca-certificates.crt rootwell-deliver rootwelld"
	for _, m := range manifests {
		headers, data := layerEntries(t, l, m)
		var names []string
		for _, hdr := range headers {
			names = append(names, hdr.Name)
			if hdr.Uid != 0 || hdr.Gid != 0 {
				t.Errorf("%s is owned by %d:%d, want root", hdr.Name, hdr.Uid, hdr.Gid)
			}
			switch {
			case strings.HasSuffix(hdr.Name, "/"):
				if hdr.Typeflag != tar.TypeDir || hdr.Mode != 0o755 {
					t.Errorf("%s is %c %o, want a folder 755", hdr.Name, hdr.Typeflag, hdr.Mode)
				}
			case hdr.Name == "rootwelld" || hdr.Name == "rootwell-deliver":
				if hdr.Typeflag != tar.TypeReg || hdr.Mode != 0o555 {
					t.Errorf("%s is %c %o, want a plain file 555", hdr.Name, hdr.Typeflag, hdr.Mode)
				}
				if string(data[hdr.Name]) != hdr.Name+" for "+m.Platform.Architecture {
					t.Errorf("%s in the %s image is %q", hdr.Name, m.Platform.Architecture, data[hdr.Name])
				}
			default:
				if hdr.Typeflag != tar.TypeReg || hdr.Mode != 0o444 {
					t.Errorf("%s is %c %o, want a plain file 444", hdr.Name, hdr.Typeflag, hdr.Mode)
				}
			}
		}
		if strings.Join(names, " ") != want {
			t.Errorf("the %s image holds %v, want %s", m.Platform.Architecture, names, want)
		}
	}
}

// A name that could reach outside the image's root, or be read two ways, is
// refused, and so is a name given twice or one that is a file and a folder.
func TestTheImageRefusesNamesOutsideItself(t *testing.T) {
	for _, name := range []string{"", "/etc/passwd", "../etc/passwd", "assets/../../x", "a//b", "a/./b", "a/", `a\b`, "a\x00b"} {
		if _, err := Build([]Image{{Platform: Platform{"amd64", "linux"}, Files: []File{{Name: name}}}}, nil); err == nil {
			t.Errorf("the name %q was accepted", name)
		}
	}
	for name, files := range map[string][]File{
		"twice":               {{Name: "assets/a.js"}, {Name: "assets/a.js"}},
		"a file and a folder": {{Name: "assets"}, {Name: "assets/a.js"}},
	} {
		if _, err := Build([]Image{{Platform: Platform{"amd64", "linux"}, Files: files}}, nil); err == nil {
			t.Errorf("a name given %s was accepted", name)
		}
	}
}

// The image starts the service as the Dockerfile's last stage does. Read from
// the Dockerfile rather than restated, so the two cannot drift.
func TestTheImageStartsWhatTheDockerfileStarts(t *testing.T) {
	dockerfile, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	last := func(pattern string) []byte {
		all := regexp.MustCompile(pattern).FindAllSubmatch(dockerfile, -1)
		if len(all) == 0 {
			t.Fatalf("the Dockerfile no longer has a line matching %s", pattern)
		}
		return all[len(all)-1][1]
	}
	var wantCmd, wantEntry []string
	if err := json.Unmarshal(last(`(?m)^CMD (\[.*\])$`), &wantCmd); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(last(`(?m)^ENTRYPOINT (\[.*\])$`), &wantEntry); err != nil {
		t.Fatal(err)
	}
	user := string(last(`(?m)^USER (\S+)$`))

	img := Rootwell("v9.9.9", "amd64", nil, nil, nil, nil)
	if img.User != user {
		t.Errorf("the image runs as %q, the Dockerfile as %q", img.User, user)
	}
	if strings.Join(img.Entrypoint, " ") != strings.Join(wantEntry, " ") {
		t.Errorf("the image starts %v, the Dockerfile %v", img.Entrypoint, wantEntry)
	}
	if strings.Join(img.Cmd, " ") != strings.Join(wantCmd, " ") {
		t.Errorf("the image runs %v, the Dockerfile %v", img.Cmd, wantCmd)
	}
}

// The public roots are Mozilla's list as it came (ADR 0118): authorities, each
// once, and nothing beside them. Go leaves out a certificate it cannot read
// and says nothing, so each one is read here.
func TestThePublicRootsAreAuthoritiesAndNothingElse(t *testing.T) {
	roots, err := os.ReadFile("../../deploy/ca-certificates.crt")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[[sha256.Size]byte]bool{}
	var again bytes.Buffer
	for block, rest := pem.Decode(roots); block != nil; block, rest = pem.Decode(rest) {
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("Go cannot read root %d: %v", len(seen)+1, err)
		}
		if !c.BasicConstraintsValid || !c.IsCA || !bytes.Equal(c.RawIssuer, c.RawSubject) {
			t.Errorf("%s is not a root authority", c.Subject)
		}
		if seen[sha256.Sum256(c.Raw)] {
			t.Errorf("%s stands in the list twice", c.Subject)
		}
		seen[sha256.Sum256(c.Raw)] = true
		if err := pem.Encode(&again, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(again.Bytes(), roots) {
		t.Error("the list holds something beside its certificates")
	}
	// Mozilla trusts more than a hundred; a short list is a broken download.
	if len(seen) < 50 {
		t.Errorf("the list holds %d roots", len(seen))
	}
}

// The development image, which the drills run, and the release image trust one
// list: the file the test above reads.
func TestBothImagesCarryOneListOfPublicRoots(t *testing.T) {
	for name, line := range map[string]string{
		"../../Dockerfile":       "\nFROM scratch AS trust-base\nCOPY deploy/ca-certificates.crt /" + RootsPath + "\n",
		"../../scripts/build.sh": ` -roots deploy/ca-certificates.crt \`,
	} {
		file, err := os.ReadFile(filepath.FromSlash(name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(file), line) != 1 || strings.Count(string(file), RootsPath) > 1 {
			t.Errorf("%s does not take the public roots from deploy/ca-certificates.crt alone", name)
		}
	}
}

// BuildRelease takes rootwelld for each server processor from dist, the pages
// from the folder build.sh assembled and the roots from the repository, and
// refuses to make an image that would start and then fail.
func TestBuildReleaseTakesTheReleaseFilesAndRefusesAnIncompleteSet(t *testing.T) {
	roots, err := os.ReadFile("../../deploy/ca-certificates.crt")
	if err != nil {
		t.Fatal(err)
	}
	setup := func(t *testing.T) (dist, assets, rootsFile string) {
		t.Helper()
		dir := t.TempDir()
		dist, assets, rootsFile = filepath.Join(dir, "dist"), filepath.Join(dir, "assets"), filepath.Join(dir, "roots.pem")
		for _, d := range []string{dist, assets} {
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		write := func(path, content string) {
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		for _, program := range []string{"rootwelld", "rootwell-deliver"} {
			for _, arch := range []string{"amd64", "arm64"} {
				write(filepath.Join(dist, program+"_v9.9.9_linux_"+arch), program+" for "+arch)
			}
		}
		for _, name := range ServedAssets {
			write(filepath.Join(assets, name), "the page "+name)
		}
		// Lying beside the pages, as in a working tree; never served.
		write(filepath.Join(assets, "README.md"), "notes")
		write(filepath.Join(assets, "planted.key"), "not a real secret")
		if err := os.WriteFile(rootsFile, roots, 0o644); err != nil {
			t.Fatal(err)
		}
		return dist, assets, rootsFile
	}

	dist, assets, rootsFile := setup(t)
	l, err := BuildRelease("v9.9.9", dist, assets, rootsFile)
	if err != nil {
		t.Fatal(err)
	}
	again, err := BuildRelease("v9.9.9", dist, assets, rootsFile)
	if err != nil || again.Index.Digest != l.Index.Digest {
		t.Fatalf("two builds of one set of files differ: %v", err)
	}
	manifests, err := l.Manifests()
	if err != nil {
		t.Fatal(err)
	}
	_, data := layerEntries(t, l, manifests[0])
	if !bytes.Equal(data[RootsPath], roots) || string(data["assets/ui.js"]) != "the page ui.js" {
		t.Error("the image does not carry the release's files as given")
	}
	// Each image has the programs of its own processor, each under its own name.
	for i, arch := range []string{"amd64", "arm64"} {
		_, data := layerEntries(t, l, manifests[i])
		if string(data["rootwelld"]) != "rootwelld for "+arch || string(data["rootwell-deliver"]) != "rootwell-deliver for "+arch {
			t.Errorf("the image for %s carries %q and %q", arch, data["rootwelld"], data["rootwell-deliver"])
		}
	}
	served := 0
	for name := range data {
		if strings.HasPrefix(name, "assets/") && !strings.HasSuffix(name, "/") {
			served++
		}
	}
	if served != len(ServedAssets) || data["assets/README.md"] != nil || data["assets/planted.key"] != nil {
		t.Errorf("the image carries %d pages, want exactly the %d rootwelld serves", served, len(ServedAssets))
	}

	for name, spoil := range map[string]func(dist, assets, roots string){
		"no rootwelld for arm64": func(dist, _, _ string) { _ = os.Remove(filepath.Join(dist, "rootwelld_v9.9.9_linux_arm64")) },
		"no rootwell-deliver": func(dist, _, _ string) {
			_ = os.Remove(filepath.Join(dist, "rootwell-deliver_v9.9.9_linux_amd64"))
		},
		"no browser engine": func(_, assets, _ string) { _ = os.Remove(filepath.Join(assets, "rootwell.wasm")) },
		"no engine runtime": func(_, assets, _ string) { _ = os.Remove(filepath.Join(assets, "wasm_exec.js")) },
		"an empty page":     func(_, assets, _ string) { _ = os.WriteFile(filepath.Join(assets, "ui.js"), nil, 0o644) },
		"a folder for a page": func(_, assets, _ string) {
			_ = os.Remove(filepath.Join(assets, "ui.js"))
			_ = os.Mkdir(filepath.Join(assets, "ui.js"), 0o755)
		},
		"roots with no certificate": func(_, _, roots string) { _ = os.WriteFile(roots, []byte("not a certificate"), 0o644) },
		"no roots":                  func(_, _, roots string) { _ = os.Remove(roots) },
	} {
		t.Run(name, func(t *testing.T) {
			dist, assets, rootsFile := setup(t)
			spoil(dist, assets, rootsFile)
			if _, err := BuildRelease("v9.9.9", dist, assets, rootsFile); err == nil {
				t.Errorf("an image was built with %s", name)
			}
		})
	}
}

// The pages the image carries are the pages rootwelld serves: read from
// gate.go's table rather than restated, so a page added there and forgotten
// here fails, and so does one dropped there and still shipped.
func TestTheImageCarriesThePagesRootwelldServes(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "../../cmd/rootwelld/gate.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var served []string
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || spec.Names[0].Name != "workbenchFiles" || len(spec.Values) != 1 {
			return true
		}
		for _, elt := range spec.Values[0].(*ast.CompositeLit).Elts {
			lit := elt.(*ast.KeyValueExpr).Value.(*ast.BasicLit)
			name, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatal(err)
			}
			served = append(served, name)
		}
		return false
	})
	if len(served) == 0 {
		t.Fatal("gate.go no longer has a workbenchFiles table to compare with")
	}
	sort.Strings(served)
	served = slices.Compact(served)
	want := append([]string(nil), ServedAssets...)
	sort.Strings(want)
	if !slices.Equal(served, want) {
		t.Errorf("rootwelld serves %v, the image carries %v", served, want)
	}
}

// A layout read back is the layout written, and a blob that does not hash to
// its name, or one the index needs and the archive lacks, is refused.
func TestALayoutIsReadBackAndATamperedOneIsRefused(t *testing.T) {
	l := build(t, images("v9.9.9"))
	written := archive(t, l)

	back, err := ReadTar(bytes.NewReader(written))
	if err != nil {
		t.Fatal(err)
	}
	if back.Index.Digest != l.Index.Digest || len(back.Blobs) != len(l.Blobs) {
		t.Error("the layout read back is not the one written")
	}

	// One byte of one blob changed, inside the archive. The layer is
	// compressed, so a byte of the compressed blob is what changes.
	at := len(written) / 2
	tampered := append([]byte(nil), written...)
	tampered[at] ^= 0xff
	if _, err := ReadTar(bytes.NewReader(tampered)); err == nil {
		t.Error("an archive with a changed byte was accepted")
	}

	// A blob the index needs, missing.
	missing := &Layout{Blobs: map[string][]byte{}, Index: l.Index}
	for d, b := range l.Blobs {
		missing.Blobs[d] = b
	}
	for d := range missing.Blobs {
		if d != l.Index.Digest {
			delete(missing.Blobs, d)
			break
		}
	}
	if err := missing.Verify(); err == nil {
		t.Error("a layout missing a blob verified")
	}

	// And a blob nothing references is held to its name all the same: an
	// archive carrying anything that is not what it says is not this
	// release's, whether or not the index happens to reach it.
	junk := &Layout{Blobs: map[string][]byte{}, Index: l.Index}
	for d, b := range l.Blobs {
		junk.Blobs[d] = b
	}
	junk.Blobs["sha256:"+strings.Repeat("0", 64)] = []byte("not what its name says")
	if _, err := ReadTar(bytes.NewReader(archive(t, junk))); err == nil {
		t.Error("an archive carrying a blob that does not hash to its name was accepted")
	}
}
