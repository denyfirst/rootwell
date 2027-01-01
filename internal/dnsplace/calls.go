package dnsplace

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxAnswer bounds every answer read.
	MaxAnswer = 1 << 20
	// maxWait is the longest a place may ask to wait before a request is sent again,
	// and Tries is how often one is sent. deSEC counts some requests by the minute, so
	// it is a little more than that. A longer wait is left to the caller.
	maxWait = 65 * time.Second
	Tries   = 3
)

// busy is ErrBusy with the wait that was asked for.
type busy struct{ wait time.Duration }

func (busy) Error() string { return ErrBusy.Error() }
func (busy) Unwrap() error { return ErrBusy }

// Wait is how long the place asked to wait, when err is ErrBusy and it said so.
func Wait(err error) time.Duration {
	var b busy
	if errors.As(err, &b) {
		return b.wait
	}
	return 0
}

// HTTP returns a client for the interface of one place: over TLS to a server the
// public roots vouch for, through no proxy.
func HTTP() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second,
			IdleConnTimeout: 30 * time.Second, MaxIdleConns: 2, MaxConnsPerHost: 2,
			MaxResponseHeaderBytes: 64 << 10, ForceAttemptHTTP2: true,
		},
	}
}

// Calls sends requests to one place. It follows no redirect, and reads answers that
// end.
type Calls struct {
	client *http.Client
	// Sleep waits before a request is sent again. Only a test sets it.
	Sleep func(context.Context, time.Duration) error
}

// Through returns Calls that go through client.
func Through(client *http.Client) *Calls {
	own := *client
	own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Calls{client: &own, Sleep: sleep}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Answer is what a place answered.
type Answer struct {
	Status int
	Header http.Header
	Body   []byte
}

// Unsaid is a wait nobody said the length of.
const Unsaid time.Duration = -1

// Do sends the request build makes. When asked says that the place asks to wait, the
// request is made and sent again after a short wait. A long one is ErrBusy, and so is
// Unsaid, or one that ctx leaves no time for.
func (c *Calls) Do(ctx context.Context, build func() (*http.Request, error), asked func(a Answer, try int) (time.Duration, bool)) (Answer, error) {
	for try := 1; ; try++ {
		req, err := build()
		if err != nil {
			return Answer{}, ErrInput
		}
		res, err := c.client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return Answer{}, ctx.Err()
			}
			return Answer{}, ErrDown
		}
		body, readErr := io.ReadAll(io.LimitReader(res.Body, MaxAnswer+1))
		_ = res.Body.Close()
		switch {
		case ctx.Err() != nil:
			return Answer{}, ctx.Err()
		case readErr != nil:
			return Answer{}, ErrDown
		case len(body) > MaxAnswer:
			return Answer{}, ErrAnswer
		}
		a := Answer{Status: res.StatusCode, Header: res.Header, Body: body}
		wait, yes := asked(a, try)
		if !yes {
			return a, nil
		}
		if wait < 0 || wait > maxWait || try >= Tries || !leaves(ctx, wait) {
			return Answer{}, busy{max(wait, 0)}
		}
		if err := c.Sleep(ctx, wait); err != nil {
			return Answer{}, err
		}
	}
}

// leaves reports whether ctx leaves time for wait.
func leaves(ctx context.Context, wait time.Duration) bool {
	end, ends := ctx.Deadline()
	return !ends || time.Until(end) > wait
}

// TooMany is asked for a place that answers 429 and says how long to wait.
func TooMany(a Answer, _ int) (time.Duration, bool) {
	if a.Status != http.StatusTooManyRequests {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(a.Header.Get("Retry-After")))
	if err != nil || n < 0 || n > 86400 {
		return Unsaid, true
	}
	return time.Duration(n) * time.Second, true
}
