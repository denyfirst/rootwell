package dnsplace

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func ask(ctx context.Context, address string) func() (*http.Request, error) {
	return func() (*http.Request, error) { return http.NewRequestWithContext(ctx, http.MethodGet, address, nil) }
}

var errStop = errors.New("stop here")

func TestCallsWaitAsAskedAndNoLonger(t *testing.T) {
	t.Parallel()
	for what, c := range map[string]struct {
		header   string
		times    int32 // how often it is asked to wait
		want     error
		sent     int32
		slept    []time.Duration
		toWait   time.Duration
		answered bool
	}{
		"never":             {"", 0, nil, 1, nil, 0, true},
		"twice":             {"7", 2, nil, 3, []time.Duration{7 * time.Second, 7 * time.Second}, 0, true},
		"no time at all":    {"0", 1, nil, 2, []time.Duration{0}, 0, true},
		"always":            {"30", 99, ErrBusy, 3, []time.Duration{30 * time.Second, 30 * time.Second}, 30 * time.Second, false},
		"a minute":          {"65", 1, nil, 2, []time.Duration{65 * time.Second}, 0, true},
		"longer than that":  {"66", 99, ErrBusy, 1, nil, 66 * time.Second, false},
		"a day":             {"86400", 99, ErrBusy, 1, nil, 24 * time.Hour, false},
		"longer than a day": {"86401", 99, ErrBusy, 1, nil, 0, false},
		"without saying":    {"", 99, ErrBusy, 1, nil, 0, false},
		"a date":            {"Wed, 30 Dec 2026 10:00:00 GMT", 99, ErrBusy, 1, nil, 0, false},
		"less than nothing": {"-5", 99, ErrBusy, 1, nil, 0, false},
	} {
		var sent atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if sent.Add(1) <= c.times {
				w.Header().Set("Retry-After", c.header)
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte("here"))
		}))
		calls := Through(srv.Client())
		var slept []time.Duration
		calls.Sleep = func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }
		a, err := calls.Do(context.Background(), ask(context.Background(), srv.URL), TooMany)
		if !errors.Is(err, c.want) || sent.Load() != c.sent || fmt.Sprint(slept) != fmt.Sprint(c.slept) || Wait(err) != c.toWait || (string(a.Body) == "here") != c.answered {
			t.Errorf("asked to wait %s: %v %q after %d requests and %v, to wait %v", what, err, a.Body, sent.Load(), slept, Wait(err))
		}
		if err != nil && err.Error() != ErrBusy.Error() {
			t.Errorf("%s: it reads %q", what, err)
		}
		srv.Close()
	}
	// Whoever has less time than it takes hears at once that it is too long.
	for end, slept := range map[time.Duration]int{40 * time.Second: 1, 20 * time.Second: 0} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		ctx, done := context.WithTimeout(context.Background(), end)
		calls := Through(srv.Client())
		n := 0
		calls.Sleep = func(context.Context, time.Duration) error { n++; return errStop }
		_, err := calls.Do(ctx, ask(ctx, srv.URL), TooMany)
		if n != slept || slept == 0 && (!errors.Is(err, ErrBusy) || Wait(err) != 30*time.Second) {
			t.Errorf("with %v left: %v after %d waits", end, err, n)
		}
		done()
		srv.Close()
	}
	if Wait(nil) != 0 || Wait(ErrBusy) != 0 {
		t.Error("nobody asked to wait")
	}
}

func TestCallsReadWhatEndsAndFollowNothing(t *testing.T) {
	t.Parallel()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	var elsewhere atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/other", func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) })
	mux.HandleFunc("/most", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(strings.Repeat("a", MaxAnswer))) })
	mux.HandleFunc("/more", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(strings.Repeat("a", MaxAnswer+1))) })
	mux.HandleFunc("/cut", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("half"))
	})
	mux.HandleFunc("/stop", func(_ http.ResponseWriter, r *http.Request) {
		stop()
		<-r.Context().Done() // an answer could be there before the call has stopped
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	calls := Through(srv.Client())
	if a, err := calls.Do(ctx, ask(ctx, srv.URL+"/away"), TooMany); err != nil || a.Status != http.StatusTemporaryRedirect || elsewhere.Load() != 0 {
		t.Errorf("sent on: %d %v, and %d went there", a.Status, err, elsewhere.Load())
	}
	if a, err := calls.Do(ctx, ask(ctx, srv.URL+"/most"), TooMany); err != nil || len(a.Body) != MaxAnswer {
		t.Errorf("the longest answer: %d bytes, %v", len(a.Body), err)
	}
	for path, want := range map[string]error{"/more": ErrAnswer, "/cut": ErrDown} {
		if a, err := calls.Do(ctx, ask(ctx, srv.URL+path), TooMany); !errors.Is(err, want) || a.Body != nil {
			t.Errorf("%s: %d bytes, %v", path, len(a.Body), err)
		}
	}
	// Nobody vouches for this server but the test's own client.
	if _, err := Through(HTTP()).Do(ctx, ask(ctx, srv.URL+"/most"), TooMany); !errors.Is(err, ErrDown) {
		t.Errorf("a server the public roots do not know: %v", err)
	}
	if _, err := calls.Do(ctx, ask(ctx, "https://\x7f"), TooMany); !errors.Is(err, ErrInput) {
		t.Errorf("an address that is none: %v", err)
	}
	if _, err := calls.Do(ctx, ask(ctx, srv.URL+"/stop"), TooMany); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped on the way: %v", err)
	}
	if err := sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped while it waits: %v", err)
	}
	if err := sleep(context.Background(), time.Millisecond); err != nil {
		t.Errorf("a short wait: %v", err)
	}
}

func TestPlacesAreReachedDirectly(t *testing.T) {
	t.Parallel()
	c := HTTP()
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.RootCAs != nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Error("the client goes through a proxy, or believes somebody else")
	}
	if c.Timeout <= 0 || c.Timeout > time.Minute || tr.MaxResponseHeaderBytes <= 0 || tr.TLSHandshakeTimeout <= 0 || tr.ResponseHeaderTimeout <= 0 {
		t.Error("the client may wait forever")
	}
	if before := c.CheckRedirect; before != nil || Through(c).client.CheckRedirect == nil || c.CheckRedirect != nil {
		t.Error("a client given to Through is changed, or follows redirects")
	}
}
