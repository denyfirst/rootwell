package ociimage

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// Repository is where the release's image is published.
const Repository = "ghcr.io/denyfirst/rootwell"

// Source is the repository the image is built from. GHCR reads this label to
// link the package to it.
const Source = "https://github.com/denyfirst/rootwell"

// Architectures the image is built for: the Linux targets scripts/build.sh
// builds rootwelld for, which are the servers a container runs on.
var Architectures = []string{"amd64", "arm64"}

// RootsPath is where the image keeps the public roots: the first file Go's
// x509.SystemCertPool reads on Linux. Website check trusts them, and so does
// the mail server an alert goes to.
const RootsPath = "etc/ssl/certs/ca-certificates.crt"

// Rootwell is the image a release ships for one processor: the service, the
// pages and browser engine it serves from /assets, the public roots, and the
// program that install.sh takes out of it for the server itself (ADR 0136). It
// starts as the Dockerfile's last stage does; the compose file then runs it
// as the owner of the data and key folders.
func Rootwell(tag, arch string, rootwelld, deliver []byte, assets []File, roots []byte) Image {
	files := []File{
		{Name: "rootwelld", Mode: 0o555, Data: rootwelld},
		{Name: "rootwell-deliver", Mode: 0o555, Data: deliver},
		{Name: RootsPath, Mode: 0o444, Data: roots},
	}
	for _, a := range assets {
		files = append(files, File{Name: "assets/" + a.Name, Mode: 0o444, Data: a.Data})
	}
	return Image{
		Platform:   Platform{Architecture: arch, OS: "linux"},
		Files:      files,
		User:       "65532:65532",
		Entrypoint: []string{"/rootwelld"},
		Cmd:        []string{"serve", "/data", "/key/instance.key", "/assets"},
		Labels: map[string]string{
			"org.opencontainers.image.source":  Source,
			"org.opencontainers.image.version": tag,
		},
	}
}

// BuildRelease reads the release's Linux programs out of dist, the pages
// from the assets folder build.sh assembled and the public roots, and builds
// the image for every architecture.
func BuildRelease(tag, dist, assetsDir, rootsFile string) (*Layout, error) {
	assets, err := readAssets(assetsDir)
	if err != nil {
		return nil, err
	}
	// #nosec G304 -- the roots file in this repository, named by build.sh
	roots, err := os.ReadFile(rootsFile)
	if err != nil {
		return nil, fmt.Errorf("the image needs the public roots: %w", err)
	}
	if !x509.NewCertPool().AppendCertsFromPEM(roots) {
		return nil, errors.New("the public roots file holds no certificate")
	}

	var images []Image
	for _, arch := range Architectures {
		var programs [2][]byte
		for i, program := range []string{"rootwelld", "rootwell-deliver"} {
			name := fmt.Sprintf("%s_%s_linux_%s", program, tag, arch)
			// #nosec G304 -- a file the build script itself just wrote
			content, err := os.ReadFile(filepath.Join(dist, name))
			if err != nil {
				return nil, fmt.Errorf("the image needs %s: %w", name, err)
			}
			programs[i] = content
		}
		images = append(images, Rootwell(tag, arch, programs[0], programs[1], assets, roots))
	}
	return Build(images, map[string]string{
		"org.opencontainers.image.source":  Source,
		"org.opencontainers.image.version": tag,
	})
}

// ServedAssets are the files rootwelld serves from /assets, and the only
// files the image takes from the assets folder: whatever else lies there,
// a README or a stray key, is never read, as .dockerignore keeps it out of
// the development image (audit RW-05). The list is cmd/rootwelld/gate.go's,
// and a test holds the two equal.
var ServedAssets = []string{
	"alerts.html", "alerts.js", "certificates.html", "certificates.js",
	"convert.html", "convert.js", "csr-worker-client.js", "csr-worker.js",
	"favicon.svg", "file-worker-client.js", "file-worker.js", "fresh.js", "inspect.html", "inspect.js",
	"pfx-worker-client.js", "pfx-worker.js", "private-key-worker.js",
	"private-worker-client.js", "request-keep.js", "request.html", "request.js",
	"rootwell.css", "rootwell.wasm", "session.js", "theme.js", "ui.js",
	"wasm-loader.js", "wasm_exec.js",
}

// readAssets reads each served file from the assets folder, by name. Each
// has to be a plain, non-empty file, as rootwelld requires before it starts:
// an image that would refuse to serve is refused here instead.
func readAssets(dir string) ([]File, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("the image needs the pages: %w", err)
	}
	defer root.Close() //nolint:errcheck // read-only
	files := make([]File, 0, len(ServedAssets))
	for _, name := range ServedAssets {
		info, err := root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return nil, fmt.Errorf("the assets folder has no plain, non-empty %s", name)
		}
		b, err := root.ReadFile(name)
		if err != nil {
			return nil, err
		}
		files = append(files, File{Name: name, Data: b})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	return files, nil
}
