package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// asBrowser asks as one that takes compressed answers and may name what it has.
func asBrowser(g *gate, route, has string, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "https://"+localHost+route, nil)
	r.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	if has != "" {
		r.Header.Set("If-None-Match", has)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	return w
}

// An image records no file times: every file in it is of 1 January 1970, which
// Go's own file server takes for no time at all. The browser then had nothing
// to ask with, and downloaded the whole engine on every page (ADR 0127).
func TestABrowserKeepsThePagesFilesThoughAnImageRecordsNoTimes(t *testing.T) {
	g, ready, _ := readyGate(t)
	for _, name := range workbenchFiles {
		if err := os.Chtimes(filepath.Join(g.assets.Name(), name), time.Unix(0, 0), time.Unix(0, 0)); err != nil {
			t.Fatal(err)
		}
	}
	routes := []string{"/schibsted-grotesk.woff2", "/page-key.js", "/auth.js", "/qr.js", "/codes.js", "/passkey.js",
		"/watched.js", "/website-check.js", "/renewals.js", "/certificate-pfx.js", "/certificate-pfx-worker.js"}
	for route := range workbenchFiles {
		routes = append(routes, route)
	}
	pages := 0
	for _, route := range routes {
		first := asBrowser(g, route, "", ready)
		if first.Code != http.StatusOK || first.Body.Len() == 0 {
			t.Fatalf("%s: %d", route, first.Code)
		}
		if strings.HasPrefix(first.Header().Get("Content-Type"), "text/html") {
			// A page never comes back from the browser's store.
			pages++
			if first.Header().Get("Cache-Control") != "no-store" || first.Header().Get("ETag") != "" {
				t.Errorf("%s: a page may be kept: %q %q", route, first.Header().Get("Cache-Control"), first.Header().Get("ETag"))
			}
			continue
		}
		etag := first.Header().Get("ETag")
		if first.Header().Get("Cache-Control") != "no-cache" || len(etag) < 40 {
			t.Errorf("%s: a browser cannot keep it: %q %q", route, first.Header().Get("Cache-Control"), etag)
			continue
		}
		again := asBrowser(g, route, etag, ready)
		if again.Code != http.StatusNotModified || again.Body.Len() != 0 || again.Header().Get("ETag") != etag {
			t.Errorf("%s: sent again to a browser that has it: %d, %d bytes", route, again.Code, again.Body.Len())
		}
		if again.Header().Get("Content-Security-Policy") == "" || again.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: the answer without a body lost its policy", route)
		}
		for _, has := range []string{`"other"`, etag[1 : len(etag)-1], "*"} {
			if w := asBrowser(g, route, has, ready); w.Code != http.StatusOK {
				t.Errorf("%s: %d for a browser that has %s", route, w.Code, has)
			}
		}
		if w := asBrowser(g, route, `"other", W/`+etag, ready); w.Code != http.StatusNotModified {
			t.Errorf("%s: %d for a browser that has it among others", route, w.Code)
		}
	}
	if pages != 5 {
		t.Errorf("%d of the workbench's five pages were looked at", pages)
	}
	// What needs a session still does, for a browser that has the file too.
	etag := asBrowser(g, "/rootwell.wasm", "", ready).Header().Get("ETag")
	if w := asBrowser(g, "/rootwell.wasm", etag, nil); w.Code != http.StatusSeeOther {
		t.Errorf("the engine was confirmed to somebody signed out: %d", w.Code)
	}
}

// What a browser gets is the file, compressed or not, and a changed file is
// another one to it, of the same size and time too once Rootwell starts anew.
func TestAFileIsSentAsItIsCompressedOrNot(t *testing.T) {
	g, ready, _ := readyGate(t)
	engine := filepath.Join(g.assets.Name(), "rootwell.wasm")
	write := func(body string, at time.Time) {
		t.Helper()
		if err := os.WriteFile(engine, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(engine, at, at); err != nil {
			t.Fatal(err)
		}
	}
	body := strings.Repeat("the engine ", 5000)
	write(body, time.Unix(0, 0))

	packed := asBrowser(g, "/rootwell.wasm", "", ready)
	if packed.Header().Get("Content-Encoding") != "gzip" || packed.Header().Get("Content-Type") != "application/wasm" ||
		packed.Header().Get("Vary") != "Accept-Encoding" || packed.Body.Len()*10 > len(body) {
		t.Fatalf("the engine is not compressed: %q %q, %d bytes", packed.Header().Get("Content-Encoding"), packed.Header().Get("Content-Type"), packed.Body.Len())
	}
	zr, err := gzip.NewReader(bytes.NewReader(packed.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(zr); err != nil || string(got) != body {
		t.Fatalf("the compressed engine is another one: %v, %d bytes", err, len(got))
	}

	for _, takes := range []string{"", "br", "gzip;q=0", "identity, gzip; q=0.0", "xgzip"} {
		r := httptest.NewRequest(http.MethodGet, "https://"+localHost+"/rootwell.wasm", nil)
		r.Header.Set("Accept-Encoding", takes)
		r.AddCookie(ready)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Header().Get("Content-Encoding") != "" || w.Body.String() != body || w.Header().Get("ETag") == packed.Header().Get("ETag") {
			t.Errorf("a browser that takes %q got it in %q, %d bytes", takes, w.Header().Get("Content-Encoding"), w.Body.Len())
		}
	}
	head := call(g, http.MethodHead, "/rootwell.wasm", "", ready)
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("Content-Length") != "55000" {
		t.Errorf("HEAD: %d, %d bytes, length %q", head.Code, head.Body.Len(), head.Header().Get("Content-Length"))
	}
	if font := asBrowser(g, "/schibsted-grotesk.woff2", "", nil); font.Header().Get("Content-Encoding") != "" {
		t.Errorf("the typeface is compressed twice")
	}

	was := packed.Header().Get("ETag")
	write(strings.Repeat("the en9ine ", 5000), time.Unix(1, 0))
	changed := asBrowser(g, "/rootwell.wasm", was, ready)
	if changed.Code != http.StatusOK || changed.Header().Get("ETag") == was {
		t.Errorf("a changed engine was not sent: %d", changed.Code)
	}
	// The next release: as long, of the same time, and another engine.
	was = changed.Header().Get("ETag")
	write(strings.Repeat("the eng1ne ", 5000), time.Unix(1, 0))
	g.static.files = nil
	if w := asBrowser(g, "/rootwell.wasm", was, ready); w.Code != http.StatusOK || w.Header().Get("ETag") == was {
		t.Errorf("the next release's engine was not sent: %d", w.Code)
	}
}

// The engine is megabytes: over a slow line it takes longer than any other
// answer may, and it was cut off (ADR 0127).
func TestTheEngineAndABackupHaveTimeToArrive(t *testing.T) {
	g, ready, e := readyGate(t)
	fresh := call(g, http.MethodPost, "/api/fresh", `{"code":"`+e.code(t)+`"}`, ready)
	if fresh.Code != http.StatusNoContent {
		t.Fatalf("fresh code: %d", fresh.Code)
	}
	ready = sessionCookie(t, fresh)
	for route, long := range map[string]bool{"/rootwell.wasm": true, "/api/backup": true, "/certificates.js": false, "/certificates": false, "/api/session": false} {
		r := hostRequest(http.MethodGet, localHost, route, "", "")
		if route == "/api/backup" {
			r = hostRequest(http.MethodPost, localHost, route, "https://"+localHost, `{}`)
		}
		r.AddCookie(ready)
		w := &lateWriter{ResponseRecorder: httptest.NewRecorder()}
		g.ServeHTTP(w, r)
		if left := time.Until(w.until); w.Code != http.StatusOK || (left > 4*time.Minute) != long {
			t.Errorf("%s: %d, and %s to arrive", route, w.Code, left)
		}
	}
}
