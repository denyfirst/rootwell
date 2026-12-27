package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The pages' own files are public code, the same for everybody. A browser
// keeps them and asks at every use whether they are the same still, by what
// they hold: an image records no file times, and without one a browser has
// nothing to ask with (ADR 0127). A page itself is never kept: gone with a
// sign-out, it does not come back with the Back button.

// downloadTime is how long an answer of megabytes may take, instead of the
// server's few seconds: the engine and a backup, for somebody signed in. At
// 15 seconds the engine never arrived over a slow line.
const downloadTime = 5 * time.Minute

// staticFile is one of these files as it is sent.
type staticFile struct {
	once    sync.Once
	err     error
	size    int64
	changed time.Time
	digest  string
	packed  []byte // compressed; nil for one that is compressed already
}

// staticFiles holds them as they were first sent, by name. In an image they
// never change. In a folder of source they do, and are read again.
type staticFiles struct {
	mu    sync.Mutex
	files map[string]*staticFile
}

func (s *staticFiles) get(name string, size int64, changed time.Time, file io.ReadSeeker) (*staticFile, error) {
	s.mu.Lock()
	f := s.files[name]
	if f == nil || f.size != size || !f.changed.Equal(changed) {
		if s.files == nil {
			s.files = make(map[string]*staticFile)
		}
		f = &staticFile{size: size, changed: changed}
		s.files[name] = f
	}
	s.mu.Unlock()
	f.once.Do(func() { f.err = f.read(name, file) })
	if f.err != nil {
		s.mu.Lock()
		if s.files[name] == f {
			delete(s.files, name)
		}
		s.mu.Unlock()
	}
	return f, f.err
}

func (f *staticFile) read(name string, file io.ReadSeeker) error {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	sum := sha256.New()
	to := io.Writer(sum)
	var packed bytes.Buffer
	var zw *gzip.Writer
	if path.Ext(name) != ".woff2" {
		zw = gzip.NewWriter(&packed)
		to = io.MultiWriter(sum, zw)
	}
	n, err := io.Copy(to, file)
	if err != nil {
		return err
	}
	if n != f.size {
		return errors.New("the file changed while it was read")
	}
	if zw != nil {
		if err := zw.Close(); err != nil {
			return err
		}
		if int64(packed.Len()) < n {
			f.packed = bytes.Clone(packed.Bytes())
		}
	}
	f.digest = base64.RawURLEncoding.EncodeToString(sum.Sum(nil))
	return nil
}

// sendStatic answers with such a file, compressed for a browser that takes
// it so, and with 304 for one that has it already. Nothing in these files is
// secret or comes from a request, so their compressed size tells nothing.
func (g *gate) sendStatic(w http.ResponseWriter, r *http.Request, name, contentType string, size int64, changed time.Time, file io.ReadSeeker) {
	f, err := g.static.get(name, size, changed, file)
	if err != nil {
		http.Error(w, "asset unavailable", http.StatusServiceUnavailable)
		return
	}
	h := w.Header()
	h.Set("Content-Type", contentType)
	etag, body := f.digest, file
	if f.packed != nil {
		h.Add("Vary", "Accept-Encoding")
		if takesGzip(r.Header) {
			h.Set("Content-Encoding", "gzip")
			etag, body = f.digest+".gz", bytes.NewReader(f.packed)
			size = int64(len(f.packed))
		}
	}
	if path.Ext(name) != ".html" {
		h.Set("Cache-Control", "no-cache")
		h.Set("ETag", `"`+etag+`"`)
		if hasIt(r.Header, h.Get("ETag")) {
			for _, gone := range []string{"Content-Type", "Content-Encoding"} {
				h.Del(gone)
			}
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	if path.Ext(name) == ".wasm" {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(downloadTime))
	}
	if r.Method != http.MethodGet {
		return
	}
	if _, err := body.Seek(0, io.SeekStart); err == nil {
		_, _ = io.Copy(w, body)
	}
}

// hasIt says whether the browser named the file it is about to be sent.
func hasIt(h http.Header, etag string) bool {
	for _, line := range h.Values("If-None-Match") {
		for one := range strings.SplitSeq(line, ",") {
			if strings.TrimPrefix(strings.TrimSpace(one), "W/") == etag {
				return true
			}
		}
	}
	return false
}

// takesGzip says whether the browser takes a compressed answer. One that
// names gzip with a weight of zero does not.
func takesGzip(h http.Header) bool {
	for _, line := range h.Values("Accept-Encoding") {
		for one := range strings.SplitSeq(line, ",") {
			coding, rest, _ := strings.Cut(one, ";")
			if !strings.EqualFold(strings.TrimSpace(coding), "gzip") {
				continue
			}
			key, weight, weighed := strings.Cut(rest, "=")
			if !weighed || !strings.EqualFold(strings.TrimSpace(key), "q") {
				return true
			}
			q, err := strconv.ParseFloat(strings.TrimSpace(weight), 64)
			return err == nil && q > 0
		}
	}
	return false
}
