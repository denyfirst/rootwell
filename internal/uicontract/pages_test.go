package uicontract

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"testing"
)

// The files the gate serves from web/workbench, apart from the engine and its
// runtime, which are built at release.
var pageAssetNames = []string{
	"certificates.html", "certificates.js", "inspect.html", "inspect.js", "convert.html", "convert.js",
	"request.html", "request.js", "request-keep.js", "alerts.html", "alerts.js", "ui.js", "rootwell.css", "theme.js", "session.js", "favicon.svg",
	"wasm-loader.js", "private-worker-client.js", "private-key-worker.js", "pfx-worker-client.js", "pfx-worker.js",
	"csr-worker-client.js", "csr-worker.js", "file-worker-client.js", "file-worker.js",
}

func pageAssets(t *testing.T) map[string]string {
	t.Helper()
	assets := make(map[string]string, len(pageAssetNames))
	for _, name := range pageAssetNames {
		assets[name] = repositoryFile(t, "web", "workbench", name)
	}
	return assets
}

// Every page and script comes from this server: no remote file, no inline
// script and no inline event handler, so the server's policy can forbid both.
func TestPagesAreSelfContained(t *testing.T) {
	for name, content := range pageAssets(t) {
		if len(content) == 0 || len(content) > 1<<20 {
			t.Errorf("asset %q size = %d, want 1..1048576", name, len(content))
		}
	}
	remoteReference := regexp.MustCompile(`(?i)(?:src|href)\s*=\s*["'](?:https?:|//)`)
	// A person may be led to these pages, in a tab of its own that learns nothing of
	// where they came from. The browser loads nothing from there by itself.
	elsewhere := regexp.MustCompile(`<a href="https://(?:desec\.io/(?:tokens|signup)|console\.aws\.amazon\.com/cloudshell|shell\.azure\.com)" target="_blank" rel="noopener noreferrer">`)
	inlineScript := regexp.MustCompile(`(?i)<script(?:\s[^>]*)?>\s*[^<\s]`)
	for name, page := range designedPages(t) {
		if remoteReference.MatchString(elsewhere.ReplaceAllString(page, "")) {
			t.Errorf("%s loads a file from another server", name)
		}
		if inlineScript.MatchString(page) || regexp.MustCompile(`(?i)\son[a-z]+\s*=`).MatchString(page) {
			t.Errorf("%s carries inline script or an inline event handler", name)
		}
		for _, src := range regexp.MustCompile(`<script[^>]*>`).FindAllString(page, -1) {
			if !regexp.MustCompile(`^<script src="/[a-z0-9_-]+\.js"( defer)?>$`).MatchString(src) {
				t.Errorf("%s loads a script other than one of its own: %s", name, src)
			}
		}
	}
}

// The scripts that read the files a person chooses have no network, storage,
// worker or HTML-writing capability of their own; the engine loader fetches
// only the engine; each worker client runs one bounded, cancellable worker
// that clears what it was given.
func TestPagesSeparateFileAndNetworkCapabilities(t *testing.T) {
	assets := pageAssets(t)
	fileReading := map[string]string{"inspect.js": assets["inspect.js"], "convert.js": assets["convert.js"],
		"request.js": assets["request.js"], "ui.js": assets["ui.js"]}
	for name, script := range fileReading {
		for _, forbidden := range []string{
			"fetch(", "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon",
			"serviceWorker", "Worker(", "SharedWorker", "import(",
			"FileReader", "readAs", "indexedDB", "caches.", "localStorage", "sessionStorage",
			"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
		} {
			if strings.Contains(script, forbidden) {
				t.Errorf("%s reads files and must not use %q", name, forbidden)
			}
		}
	}
	// Certificates talks to its own API, and nothing else; the API calls are
	// listed by scripts/test-certificates.mjs.
	for _, forbidden := range []string{"XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon", "serviceWorker", "SharedWorker",
		"import(", "FileReader", "indexedDB", "caches.", "localStorage", "sessionStorage",
		"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "https://", "http://"} {
		if strings.Contains(assets["certificates.js"], forbidden) {
			t.Errorf("certificates.js must not use %q", forbidden)
		}
	}
	// Request's new keys are made and kept by Rootwell: request-keep.js sends
	// the typed names to this Rootwell's own request endpoint, and touches no
	// file, worker or page element. request.js, which reads key files, calls it
	// and makes no request itself (checked above).
	keep := assets["request-keep.js"]
	for _, forbidden := range []string{".files", "arrayBuffer", "FileReader", "readAs", "Uint8Array", "Worker(", "import(", "document",
		"XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon", "localStorage", "sessionStorage", "indexedDB", "innerHTML", "eval(", "https://", "http://"} {
		if strings.Contains(keep, forbidden) {
			t.Errorf("request-keep.js must not use %q", forbidden)
		}
	}
	if strings.Count(keep, "fetch(") != 1 || !strings.Contains(keep, `send("/api/inventory")`) || !strings.Contains(keep, `send("/api/requests/create"`) ||
		strings.Count(keep, "send(\"") != 2 || !strings.Contains(keep, `credentials: "same-origin"`) || !strings.Contains(keep, `redirect: "error"`) {
		t.Error("request-keep.js must ask only this Rootwell for the list's count and a new request")
	}
	// Alerts talks to /api/alerts only, and reads no file.
	alertsScript := assets["alerts.js"]
	for _, forbidden := range []string{".files", "arrayBuffer", "FileReader", "readAs", "Worker(", "import(", "XMLHttpRequest", "WebSocket",
		"EventSource", "sendBeacon", "localStorage", "sessionStorage", "indexedDB", "innerHTML", "eval(", "https://", "http://"} {
		if strings.Contains(alertsScript, forbidden) {
			t.Errorf("alerts.js must not use %q", forbidden)
		}
	}
	if strings.Count(alertsScript, "fetch(") != 1 || regexp.MustCompile(`call\("/api/(?:[^a]|a[^l])`).MatchString(alertsScript) {
		t.Error("alerts.js must ask only this Rootwell's /api/alerts endpoints")
	}
	// The colour scheme script remembers one choice and touches no file.
	for _, forbidden := range []string{"fetch(", "XMLHttpRequest", ".files", "arrayBuffer", "FileReader", "innerHTML", "eval("} {
		if strings.Contains(assets["theme.js"], forbidden) {
			t.Errorf("theme.js must not use %q", forbidden)
		}
	}

	loader := assets["wasm-loader.js"]
	for _, forbidden := range []string{"document", "querySelector", ".files", "FileReader", "Uint8Array", "dataTransfer", "inspect-file", "serviceWorker", "Worker(", "SharedWorker", "import("} {
		if strings.Contains(loader, forbidden) {
			t.Errorf("WebAssembly asset loader contains file/DOM capability %q", forbidden)
		}
	}
	for _, required := range []string{
		`fetch("rootwell.wasm"`, "module: wasmModule", "rootwellExplore", "rootwellExport",
		`credentials: "same-origin"`, `redirect: "error"`, "WebAssembly.instantiateStreaming", "WebAssembly.instantiate(bytes",
	} {
		if !strings.Contains(loader, required) {
			t.Errorf("WebAssembly loader is missing restriction %q", required)
		}
	}

	workers := []struct {
		name, client, worker string
		required             []string
	}{
		{"private key", "private-worker-client.js", "private-key-worker.js", []string{`new Worker("private-key-worker.js"`,
			`setTimeout(function () { finish(true); }`, "worker.terminate()", `signal.addEventListener("abort"`, "source.fill(0)",
			"current.fill(0)", "output.fill(0)", `importScripts("wasm_exec.js")`, "WebAssembly.instantiate(request.module", "input.fill(0)",
			"currentPassword.fill(0)", "outputPassword.fill(0)", "self.rootwellPrivateInspect", "self.rootwellPrivateExport",
			`self.rootwellRole = "private-key"`}},
		{"PFX", "pfx-worker-client.js", "pfx-worker.js", []string{`new Worker("pfx-worker.js"`, "worker.terminate()",
			`signal.addEventListener("abort"`, `importScripts("wasm_exec.js")`, "self.rootwellPFXInspect", "self.rootwellPFXOutput", "bytes.fill(0)",
			`self.rootwellRole = "pfx"`}},
		{"CSR and key match", "csr-worker-client.js", "csr-worker.js", []string{`new Worker("csr-worker.js"`, "worker.terminate()",
			`signal.addEventListener("abort"`, `importScripts("wasm_exec.js")`, "bytes.fill(0)", "180000", "90000", "30000",
			"self.rootwellCertificateKeyMatch", `self.rootwellRole = "csr"`}},
		{"file reading", "file-worker-client.js", "file-worker.js", []string{`new Worker("file-worker.js"`, "worker.terminate()",
			`signal.addEventListener("abort"`, "DEADLINE_MS = 30000", "bytes.slice()", `importScripts("wasm_exec.js")`,
			"WebAssembly.instantiate(request.module", "for (const bytes of inputs) bytes.fill(0)", "self.rootwellReadFile",
			"self.rootwellUnlockKey", `self.rootwellRole = "file"`, `event.origin !== ""`}},
	}
	for _, w := range workers {
		path := assets[w.client] + "\n" + assets[w.worker]
		for _, forbidden := range []string{"fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon", "localStorage", "sessionStorage", "indexedDB", "console.", "document", "innerHTML", "eval(", "https://", "http://"} {
			if strings.Contains(path, forbidden) {
				t.Errorf("%s worker path contains forbidden capability %q", w.name, forbidden)
			}
		}
		for _, required := range w.required {
			if !strings.Contains(path, required) {
				t.Errorf("%s worker path lacks boundary %q", w.name, required)
			}
		}
	}
}

// Inspect says how many files it takes, and takes exactly that many.
func TestInspectFileHintMatchesItsLimit(t *testing.T) {
	assets := pageAssets(t)
	if !strings.Contains(assets["inspect.html"], "PEM, CRT, CER, DER or P7B, up to 8 files") ||
		!strings.Contains(assets["inspect.html"], `id="inspect-file" type="file" multiple accept=".pem,.crt,.cer,.der,.p7b,.p7c,.txt,.ca-bundle"`) {
		t.Error("Inspect does not say which files it takes")
	}
	if !strings.Contains(assets["inspect.js"], "const maxFiles = 8;") {
		t.Error("Inspect takes a different number of files than it says")
	}
	if !strings.Contains(assets["inspect.html"], "It never leaves this browser.") {
		t.Error("Inspect does not say that files stay in this browser")
	}
}

// Every element a page or its script names exists, once.
func TestPageElementReferencesResolve(t *testing.T) {
	assets := pageAssets(t)
	idPattern := regexp.MustCompile(`\sid="([A-Za-z][A-Za-z0-9_-]*)"`)
	referencePattern := regexp.MustCompile(`(?:for|aria-controls|aria-labelledby|aria-describedby)="([A-Za-z][A-Za-z0-9_-]*)"`)
	lookupPattern := regexp.MustCompile(`(?:getElementById|\$)\("([A-Za-z][A-Za-z0-9_-]*)"\)`)
	assignedPattern := regexp.MustCompile(`\.id = "([A-Za-z][A-Za-z0-9_-]*)"`)
	for _, page := range []string{"certificates", "inspect", "convert", "request"} {
		html, script := assets[page+".html"], assets[page+".js"]
		ids := make(map[string]bool)
		for _, match := range idPattern.FindAllStringSubmatch(html, -1) {
			if ids[match[1]] {
				t.Errorf("%s.html: duplicate element id %q", page, match[1])
			}
			ids[match[1]] = true
		}
		for _, match := range assignedPattern.FindAllStringSubmatch(script, -1) {
			ids[match[1]] = true
		}
		for _, match := range referencePattern.FindAllStringSubmatch(html, -1) {
			if !ids[match[1]] {
				t.Errorf("%s.html: reference %q has no element", page, match[1])
			}
		}
		lookups := lookupPattern.FindAllStringSubmatch(script, -1)
		if len(lookups) < 5 {
			t.Errorf("%s.js: only %d element lookups were found, which is too few to be right", page, len(lookups))
		}
		for _, match := range lookups {
			if !ids[match[1]] {
				t.Errorf("%s.js looks up %q, which %s.html does not have", page, match[1], page)
			}
		}
	}
}

func contrastRatio(t *testing.T, foreground, background string) float64 {
	t.Helper()
	lighter := relativeLuminance(t, foreground)
	darker := relativeLuminance(t, background)
	if lighter < darker {
		lighter, darker = darker, lighter
	}
	return (lighter + 0.05) / (darker + 0.05)
}

func relativeLuminance(t *testing.T, value string) float64 {
	t.Helper()
	var red, green, blue uint8
	if _, err := fmt.Sscanf(value, "#%02x%02x%02x", &red, &green, &blue); err != nil {
		t.Fatalf("parse color %q: %v", value, err)
	}
	channel := func(component uint8) float64 {
		linear := float64(component) / 255
		if linear <= 0.04045 {
			return linear / 12.92
		}
		return math.Pow((linear+0.055)/1.055, 2.4)
	}
	return 0.2126*channel(red) + 0.7152*channel(green) + 0.0722*channel(blue)
}

// The page's engine offers no function that parses a private key, a PFX or a
// request, and the page does not start if it does. Pages read chosen files
// only through the file worker, and every worker names its role before its
// engine starts (audit RW-20, ADR 0106).
func TestPagesHoldNoKeyFunctionAndEachWorkerNamesItsRole(t *testing.T) {
	assets := pageAssets(t)
	workerOnly := []string{"rootwellReadFile", "rootwellUnlockKey", "rootwellPrivateInspect", "rootwellPrivateExport",
		"rootwellPFXInspect", "rootwellPFXOutput", "rootwellPFXImport", "rootwellCSROperate", "rootwellCertificateKeyMatch"}
	loader := assets["wasm-loader.js"]
	if !strings.Contains(loader, "workerOnly.some(") || strings.Contains(loader, "readFile:") || strings.Contains(loader, "unlockKey:") {
		t.Error("the loader must refuse an engine that offers a worker's function, and hand none to the page")
	}
	for _, name := range workerOnly {
		if !strings.Contains(loader, `"`+name+`"`) {
			t.Errorf("the loader does not refuse %s in the page", name)
		}
	}
	for _, page := range []string{"certificates.js", "inspect.js", "convert.js", "request.js", "ui.js"} {
		for _, forbidden := range append([]string{"engine.readFile", "engine.unlockKey", ".unlockKey("}, workerOnly...) {
			if strings.Contains(assets[page], forbidden) {
				t.Errorf("%s uses %q: files and keys are read only in a worker", page, forbidden)
			}
		}
	}
	for _, page := range []string{"certificates", "inspect", "convert"} {
		if !strings.Contains(assets[page+".js"], "globalThis.rootwellFileWorker.read(engine.module") ||
			!strings.Contains(assets[page+".html"], `<script src="/file-worker-client.js" defer></script>`) {
			t.Errorf("%s does not read chosen files in the file worker", page)
		}
	}
	if strings.Count(assets["certificates.js"], "globalThis.rootwellFileWorker.unlock(") != 2 {
		t.Error("Certificates must open old-style keys in the file worker")
	}
	workers := map[string]string{
		"private-key-worker.js": `self.rootwellRole = "private-key";`, "pfx-worker.js": `self.rootwellRole = "pfx";`,
		"csr-worker.js": `self.rootwellRole = "csr";`, "file-worker.js": `self.rootwellRole = "file";`,
		"certificate-pfx-worker.js": `self.rootwellRole="certificate-pfx";`,
	}
	for name, role := range workers {
		source := assets[name]
		if name == "certificate-pfx-worker.js" {
			source = repositoryFile(t, "cmd", "rootwelld", "auth", name)
		}
		at, load := strings.Index(source, role), strings.Index(source, "importScripts(")
		if at < 0 || load < 0 || at > load || strings.Count(source, "rootwellRole") != 1 {
			t.Errorf("%s must name its role once, before its engine loads", name)
		}
	}
}
