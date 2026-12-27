package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/denyfirst/rootwell/internal/websitechain"
	"github.com/denyfirst/rootwell/internal/websiteprobe"
)

// These tests run in a bubble of testing/synctest, where time passes only
// while everybody waits: a minute in line takes no time, and is exact.

func always() bool { return true }

// checkOver gives Website check's slot back, as a check that ended does.
func checkOver(g *gate) {
	g.mu.Lock()
	g.websiteBusy = false
	g.mu.Unlock()
}

// Website check has one slot and a 5-second gap. While both a person's check
// and a watched one want it, they take turns, whoever asks more often
// (ADR 0101, ADR 0120).
func TestPeopleAndWatchedChecksTakeTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &gate{now: time.Now}
		began := time.Now()
		type turn struct {
			person bool
			at     time.Duration
		}
		var turns []turn
		done := make(chan struct{})
		for person, takes := range map[bool]time.Duration{true: 100 * time.Millisecond, false: 7 * time.Second} {
			go func() {
				defer func() { done <- struct{}{} }()
				for range 6 {
					if !g.websiteTurn(t.Context(), person, always) {
						t.Error("a check in line was refused its turn")
						return
					}
					turns = append(turns, turn{person, time.Since(began)}) // only the one that has the turn writes
					time.Sleep(takes)
					checkOver(g)
				}
			}()
		}
		<-done
		<-done
		if len(turns) != 12 {
			t.Fatalf("%d turns", len(turns))
		}
		for i, now := range turns[1:] {
			before := turns[i]
			if now.person == before.person {
				t.Fatalf("two turns in a row while the other waited: %+v", turns)
			}
			// A watched check of 7 seconds outlasts the gap; a person's does not.
			least := websiteGap
			if !before.person {
				least = 7 * time.Second
			}
			if gap := now.at - before.at; gap < least || gap > least+websiteLook {
				t.Fatalf("a turn %v after the one before it, not %v: %+v", gap, least, turns)
			}
		}
	})
}

// With nobody else in line, each kind takes turn after turn, 5 seconds apart.
func TestOneKindOfCheckTakesTurnAfterTurnAlone(t *testing.T) {
	for _, person := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			g := &gate{now: time.Now}
			began := time.Now()
			for i := range 4 {
				if !g.websiteTurn(t.Context(), person, always) {
					t.Fatal("a check alone in line was refused")
				}
				if waited := time.Since(began); waited < time.Duration(i)*websiteGap || waited > time.Duration(i)*(websiteGap+websiteLook) {
					t.Fatalf("turn %d after %v", i+1, waited)
				}
				checkOver(g)
			}
		})
	}
}

// Only one of each kind waits. A second is refused at once, and takes nothing
// from the first; one that leaves the line, for whatever reason, takes no turn
// and leaves its place free.
func TestTheLineHasOnePlaceOfEachKindAndNobodyStaysInItForNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &gate{now: time.Now}
		wait := func(ctx context.Context, person bool, may func() bool) <-chan bool {
			got := make(chan bool, 1)
			go func() { got <- g.websiteTurn(ctx, person, may) }()
			synctest.Wait()
			return got
		}
		if !g.websiteTurn(t.Context(), true, always) {
			t.Fatal("a free slot was refused")
		}
		began := time.Now()
		first, watched := wait(t.Context(), true, always), wait(t.Context(), false, always)
		if g.websiteTurn(t.Context(), true, always) || g.websiteTurn(t.Context(), false, always) || time.Since(began) != 0 {
			t.Fatalf("a second check of a kind was let into the line, or had to wait %v to be refused", time.Since(began))
		}
		// The person had the last turn: the watched check goes first.
		checkOver(g)
		if !<-watched || time.Since(began) < websiteGap {
			t.Fatalf("the watched check in line: %v", time.Since(began))
		}
		if len(first) != 0 {
			t.Fatal("two checks at once")
		}
		checkOver(g)
		if !<-first || time.Since(began) < 2*websiteGap {
			t.Fatalf("the person's check in line: %v", time.Since(began))
		}
		// The slot stays taken from here on.
		leave, left := context.WithCancel(t.Context())
		defer left()
		var over atomic.Bool
		for name, gone := range map[string]<-chan bool{
			"the request was given up": wait(leave, true, always),
			"the session ended":        wait(t.Context(), false, func() bool { return !over.Load() }),
		} {
			left()
			over.Store(true)
			if <-gone {
				t.Fatalf("%s: it took a turn", name)
			}
		}
		if g.websitePersonWaits || g.websiteWatchWaits {
			t.Fatal("a check that left still holds its place")
		}
		short, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		if began = time.Now(); g.websiteTurn(short, true, always) || time.Since(began) != time.Second {
			t.Fatalf("a wait of one second ended after %v", time.Since(began))
		}
		// Nobody waits any more, so nobody is let go first: the slot is free
		// for the one who had it last too.
		checkOver(g)
		time.Sleep(websiteGap)
		if began = time.Now(); !g.websiteTurn(t.Context(), true, always) || time.Since(began) != 0 {
			t.Fatal("a check waited behind one that had left")
		}
		// Rootwell stops: the line ends.
		person, watch := wait(t.Context(), true, always), wait(t.Context(), false, always)
		g.mu.Lock()
		g.closed = true
		g.mu.Unlock()
		if <-person || <-watch {
			t.Fatal("a turn was given after the end")
		}
	})
}

// The longest line there is: a person's check that takes all its time, then a
// watched one that does too. The next person's check is still answered within
// the time it may wait.
func TestAPersonsCheckMayWaitForTheLongestLineThereIs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &gate{now: time.Now}
		if !g.websiteTurn(t.Context(), true, always) {
			t.Fatal("a free slot was refused")
		}
		go func() {
			time.Sleep(websiteLimit)
			checkOver(g)
		}()
		go func() {
			if !g.websiteTurn(t.Context(), false, always) {
				t.Error("the watched check was refused")
			}
			time.Sleep(websiteLimit)
			checkOver(g)
		}()
		synctest.Wait()
		began := time.Now()
		line, leave := context.WithTimeout(t.Context(), websiteWait)
		defer leave()
		if !g.websiteTurn(line, true, always) {
			t.Fatalf("no turn within %v", websiteWait)
		}
		if waited := time.Since(began); waited < 2*websiteLimit {
			t.Fatalf("a turn after %v, while other checks ran", waited)
		}
	})
}

// The page waits for its answer longer than the server takes for one.
func TestThePageWaitsLongerThanACheckCanTake(t *testing.T) {
	page, err := authAssets.ReadFile("auth/website-check.js")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`setTimeout\(\(\) => controller\.abort\(\), (\d+)\)`).FindSubmatch(page)
	if found == nil {
		t.Fatal("the page's own limit was not found")
	}
	limit, err := strconv.Atoi(string(found[1]))
	if err != nil || time.Duration(limit)*time.Millisecond <= websiteWait+websiteLimit+websiteGap {
		t.Fatalf("the page gives up after %d ms; the server may answer until %v", limit, websiteWait+websiteLimit+websiteGap)
	}
}

// lateWriter keeps until when an answer may be written.
type lateWriter struct {
	*httptest.ResponseRecorder
	until time.Time
}

func (w *lateWriter) SetWriteDeadline(at time.Time) error { w.until = at; return nil }

// A person's check that finds the slot taken waits for its turn, and is
// answered; it is refused only while another one of a person's waits. A
// session that ends, or a request given up, while it waits makes no check.
func TestAPersonsCheckWaitsInLineAndEndsWithItsSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, cookie, e := readyGate(t)
		base, start := e.clock.now(), time.Now()
		g.now = func() time.Time { return base.Add(time.Since(start)) }
		checks := 0
		g.websiteCheck = func(context.Context, websiteprobe.Target, []*x509.Certificate, func() bool) (websitechain.Report, error) {
			checks++
			return websitechain.Report{State: "verified"}, nil
		}
		ask := func() *httptest.ResponseRecorder {
			return apiCall(g, "POST", "/api/website-check", websiteConsent, cookie, "https://"+localHost, true)
		}
		began := time.Now()
		if w := ask(); w.Code != http.StatusOK || time.Since(began) != 0 {
			t.Fatalf("the first check: %d after %v", w.Code, time.Since(began))
		}
		second := make(chan *httptest.ResponseRecorder, 1)
		go func() { second <- ask() }()
		synctest.Wait()
		if checks != 1 {
			t.Fatal("two checks within the gap")
		}
		if w := ask(); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "5" ||
			!strings.Contains(w.Body.String(), "already waiting for its turn") || time.Since(began) != 0 {
			t.Fatalf("a third check beside one in line: %d %s", w.Code, w.Body)
		}
		if w := <-second; w.Code != http.StatusOK || checks != 2 || time.Since(began) < websiteGap {
			t.Fatalf("the check in line: %d, %d checks after %v", w.Code, checks, time.Since(began))
		}
		// Given up while it waits: the page is left, or its tunnel ends.
		r := httptest.NewRequest("POST", "https://"+localHost+"/api/website-check", strings.NewReader(websiteConsent))
		for name, value := range map[string]string{pageKeyHeader: testPageKey, "Content-Type": "application/json",
			"Origin": "https://" + localHost, "X-Rootwell-Request": "1"} {
			r.Header.Set(name, value)
		}
		r.AddCookie(cookie)
		ctx, giveUp := context.WithTimeout(r.Context(), time.Second)
		defer giveUp()
		began = time.Now()
		w := &lateWriter{ResponseRecorder: httptest.NewRecorder()}
		g.ServeHTTP(w, r.WithContext(ctx))
		if w.Code != http.StatusUnauthorized || checks != 2 || time.Since(began) != time.Second {
			t.Fatalf("a request given up in line: %d, %d checks after %v", w.Code, checks, time.Since(began))
		}
		if may := w.until.Sub(began); may <= websiteWait+websiteLimit {
			t.Fatalf("an answer may be written for %v; the wait and the check can take %v", may, websiteWait+websiteLimit)
		}
		// A slot that never comes free: the wait ends, and says so.
		g.mu.Lock()
		g.websiteBusy = true
		g.mu.Unlock()
		began = time.Now()
		if w := ask(); w.Code != http.StatusTooManyRequests || checks != 2 || time.Since(began) != websiteWait {
			t.Fatalf("a check that got no turn: %d, %d checks after %v", w.Code, checks, time.Since(began))
		}
		checkOver(g)
		// Signed out while it waits, in another tab.
		if w := ask(); w.Code != http.StatusOK || checks != 3 {
			t.Fatalf("a check once the slot is free: %d, %d checks", w.Code, checks)
		}
		late := make(chan *httptest.ResponseRecorder, 1)
		go func() { late <- ask() }()
		synctest.Wait()
		began = time.Now()
		if w := call(g, "DELETE", "/api/session", "", cookie); w.Code != http.StatusNoContent {
			t.Fatalf("sign out: %d", w.Code)
		}
		if w := <-late; w.Code != http.StatusUnauthorized || checks != 3 || time.Since(began) > websiteLook {
			t.Fatalf("a session that ended in line: %d, %d checks after %v", w.Code, checks, time.Since(began))
		}
		if g.websiteBusy || g.websitePersonWaits {
			t.Fatal("a check that was never made holds the slot or its place")
		}
	})
}

// The answer to a check comes when the check is done, also after the time the
// server gives its other answers, over HTTP/1.1 and HTTP/2.
func TestTheAnswerToACheckMayComeLaterThanOthers(t *testing.T) {
	g, cookie, _ := readyGate(t)
	const others = 300 * time.Millisecond
	g.websiteCheck = func(context.Context, websiteprobe.Target, []*x509.Certificate, func() bool) (websitechain.Report, error) {
		time.Sleep(2 * others)
		return websitechain.Report{State: "verified"}, nil
	}
	late := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/late" {
			time.Sleep(2 * others)
			_, _ = io.WriteString(w, "late")
			return
		}
		g.ServeHTTP(w, r)
	}
	for _, http2 := range []bool{false, true} {
		// The server's own settings, with less time for an answer.
		var none atomic.Pointer[tls.Certificate]
		server := httptest.NewUnstartedServer(http.HandlerFunc(late))
		server.Config = newServer(server.Config.Handler, &none, io.Discard, time.Now)
		server.Config.TLSConfig = nil
		server.Config.WriteTimeout = others
		server.EnableHTTP2 = http2
		server.StartTLS()
		t.Cleanup(server.Close)
		client := server.Client()
		client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		}
		if response, err := client.Get("https://example.com/late"); err == nil {
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err == nil && string(body) == "late" {
				t.Fatal("the server gives every answer this much time, so this test shows nothing")
			}
		}
		g.mu.Lock()
		g.websiteLast = time.Time{}
		g.mu.Unlock()
		r, err := http.NewRequest("POST", "https://example.com/api/website-check", strings.NewReader(websiteConsent))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = localHost
		for name, value := range map[string]string{pageKeyHeader: testPageKey, "Content-Type": "application/json",
			"Origin": "https://" + localHost, "X-Rootwell-Request": "1"} {
			r.Header.Set(name, value)
		}
		r.AddCookie(cookie)
		response, err := client.Do(r)
		if err != nil {
			t.Fatalf("HTTP/2 %v: %v", http2, err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || response.StatusCode != http.StatusOK || !strings.Contains(string(body), "verified") || (response.ProtoMajor == 2) != http2 {
			t.Fatalf("%s: %d %q %v", response.Proto, response.StatusCode, body, err)
		}
	}
}

// slotWriter notes whether Website check's slot was free when the answer was
// written, and by when it was taken: a person's client can take a minute.
type slotWriter struct {
	*httptest.ResponseRecorder
	g    *gate
	busy bool
}

func (w *slotWriter) Write(p []byte) (int, error) {
	w.g.mu.Lock()
	w.busy = w.busy || w.g.websiteBusy
	w.g.mu.Unlock()
	return w.ResponseRecorder.Write(p)
}

// The slot is free once a check is over, before anybody takes its answer, and
// also when the check fails or breaks (ADR 0124).
func TestAnAnswerNobodyTakesKeepsNoSlot(t *testing.T) {
	g, cookie, _ := readyGate(t)
	ask := func() *slotWriter {
		g.websiteLast = time.Time{}
		r := httptest.NewRequest("POST", "https://"+localHost+"/api/website-check", strings.NewReader(websiteConsent))
		for name, value := range map[string]string{pageKeyHeader: testPageKey, "Content-Type": "application/json",
			"Origin": "https://" + localHost, "X-Rootwell-Request": "1"} {
			r.Header.Set(name, value)
		}
		r.AddCookie(cookie)
		w := &slotWriter{ResponseRecorder: httptest.NewRecorder(), g: g}
		func() {
			defer func() { _ = recover() }()
			g.ServeHTTP(w, r)
		}()
		return w
	}
	during := false
	for name, tc := range map[string]struct {
		check func() (websitechain.Report, error)
		code  int
	}{
		"a report":  {func() (websitechain.Report, error) { return websitechain.Report{State: "verified"}, nil }, http.StatusOK},
		"a failure": {func() (websitechain.Report, error) { return websitechain.Report{}, websiteprobe.ErrDNS }, http.StatusBadGateway},
		"a panic":   {func() (websitechain.Report, error) { panic("a fault in the check") }, http.StatusOK},
	} {
		during = false
		g.websiteCheck = func(context.Context, websiteprobe.Target, []*x509.Certificate, func() bool) (websitechain.Report, error) {
			g.mu.Lock()
			during = g.websiteBusy
			g.mu.Unlock()
			return tc.check()
		}
		w := ask()
		if w.Code != tc.code || !during || w.busy || g.websiteBusy {
			t.Errorf("%s: %d, the slot taken during the check %v, while the answer is written %v, after it %v", name, w.Code, during, w.busy, g.websiteBusy)
		}
	}
}

// The slot is given back once. While an answer is still being taken, the next
// check has it, and the end of the first request does not give that away
// (ADR 0125).
func TestALateAnswerGivesNobodyElsesSlotBack(t *testing.T) {
	g, cookie, _ := readyGate(t)
	g.websiteCheck = func(context.Context, websiteprobe.Target, []*x509.Certificate, func() bool) (websitechain.Report, error) {
		return websitechain.Report{State: "verified"}, nil
	}
	r := httptest.NewRequest("POST", "https://"+localHost+"/api/website-check", strings.NewReader(websiteConsent))
	for name, value := range map[string]string{pageKeyHeader: testPageKey, "Content-Type": "application/json",
		"Origin": "https://" + localHost, "X-Rootwell-Request": "1"} {
		r.Header.Set(name, value)
	}
	r.AddCookie(cookie)
	next := false
	g.ServeHTTP(&duringWriter{httptest.NewRecorder(), func() {
		if !next {
			g.mu.Lock()
			g.websiteLast = time.Time{}
			g.mu.Unlock()
			next = g.websiteTurn(t.Context(), false, always)
		}
	}}, r)
	if !next || !g.websiteBusy {
		t.Fatalf("the next check got the slot %v, and has it after the first request %v", next, g.websiteBusy)
	}
}

// duringWriter does something each time the answer is written.
type duringWriter struct {
	*httptest.ResponseRecorder
	during func()
}

func (w *duringWriter) Write(p []byte) (int, error) {
	w.during()
	return w.ResponseRecorder.Write(p)
}

// The hourly run checks the watched websites, then sends the alerts that are
// due. Neither begins once Rootwell stops: an alert that goes out while the
// vault closes is not written down, and goes out again after the start
// (ADR 0125).
func TestNoAlertGoesOutInAStop(t *testing.T) {
	trouble := errors.New("a fault")
	for _, tc := range []struct {
		name            string
		before, during  bool // whether Rootwell stops before the run, or in its first half
		watched, alerts error
		ran, said       string
		again           bool
	}{
		{"an ordinary hour", false, false, nil, nil, "watched alerts ", "", true},
		{"both in trouble", false, false, trouble, trouble, "watched alerts ", alertTrouble(trouble, "a watched website could not be checked, or an alert about it not sent") + "\n" + alertTrouble(trouble, "the alerts could not be prepared") + "\n", true},
		{"the run's time ended", false, false, context.DeadlineExceeded, nil, "watched alerts ", "", true},
		{"a stop while the websites are checked", false, true, nil, nil, "watched ", "", false},
		{"a stop before", true, false, nil, nil, "", "", false},
	} {
		ran, said, over := "", &strings.Builder{}, tc.before
		half := func(name string, err error) func(context.Context) error {
			return func(ctx context.Context) error {
				if _, limited := ctx.Deadline(); !limited {
					t.Errorf("%s: the %s have no limit", tc.name, name)
				}
				ran += name + " "
				over = over || tc.during
				return err
			}
		}
		again := hourly(half("watched", tc.watched), half("alerts", tc.alerts), func() bool { return over }, said)
		if ran != tc.ran || said.String() != tc.said || again != tc.again {
			t.Errorf("%s: ran %q, said %q, again %v", tc.name, ran, said, again)
		}
	}
	// Rootwell stops at the signal, and has stopped once it is closed.
	for name, end := range map[string]func(*gate){"stop": (*gate).stop, "Close": func(g *gate) { _ = g.Close() }} {
		g, _, _ := readyGate(t)
		before := g.over()
		if end(g); before || !g.over() {
			t.Errorf("%s: over before it %v, after it %v", name, before, g.over())
		}
	}
}

// A stop signal ends the line at once: requests under way may finish for five
// seconds, but no check begins in them (ADR 0124).
func TestAStopBeginsNoCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, cookie, e := readyGate(t)
		base, start := e.clock.now(), time.Now()
		g.now = func() time.Time { return base.Add(time.Since(start)) }
		checks := 0
		g.websiteCheck = func(context.Context, websiteprobe.Target, []*x509.Certificate, func() bool) (websitechain.Report, error) {
			checks++
			return websitechain.Report{State: "verified"}, nil
		}
		ask := func() *httptest.ResponseRecorder {
			return apiCall(g, "POST", "/api/website-check", websiteConsent, cookie, "https://"+localHost, true)
		}
		if w := ask(); w.Code != http.StatusOK || checks != 1 {
			t.Fatalf("before the stop: %d, %d checks", w.Code, checks)
		}
		person, watched := make(chan *httptest.ResponseRecorder, 1), make(chan bool, 1)
		go func() { person <- ask() }()
		go func() { watched <- g.websiteTurn(t.Context(), false, always) }()
		synctest.Wait()
		var none atomic.Pointer[tls.Certificate]
		began := time.Now()
		if err := newServer(g, &none, io.Discard, time.Now).Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		if w := <-person; w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "Rootwell is stopping") {
			t.Fatalf("a person's check in line: %d %s", w.Code, w.Body)
		}
		if <-watched || checks != 1 || time.Since(began) > websiteLook {
			t.Fatalf("a watched check in line, %d checks, after %v", checks, time.Since(began))
		}
		time.Sleep(websiteGap)
		if w := ask(); w.Code != http.StatusServiceUnavailable || checks != 1 {
			t.Fatalf("a check asked for during the stop: %d, %d checks", w.Code, checks)
		}
	})
}
