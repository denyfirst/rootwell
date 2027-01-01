package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/denyfirst/rootwell/internal/alerts"
	"github.com/denyfirst/rootwell/internal/delivery"
	"github.com/denyfirst/rootwell/internal/renewal"
)

// renewer is the engine of the renewals, and deliverer the one that puts certificates
// in their place on this server. Tests put others there: nothing they do goes out.
type renewer interface {
	Run(ctx context.Context, messages io.Writer)
	State() (renewal.State, error)
	Alerts() ([]alerts.Certificate, error)
	Terms(ctx context.Context) (string, error)
	Look(ctx context.Context, names []string) (renewal.Found, error)
	Anew(ctx context.Context, id string) (renewal.Found, error)
	Agree(ctx context.Context, terms string) error
	NewAccountKey(ctx context.Context) error
	Give(ctx context.Context, id string, given renewal.Given) (renewal.Place, error)
	RemovePlace(id string) error
	TurnOn(fingerprint string) (string, error)
	Get(names []string) (string, error)
	TurnOff(id string) error
	Now(id string) error
	Installed(fingerprint string) error
	Stolen(id string) error
	Revoke(fingerprint string) error
	GoOn() error
}

type deliverer interface {
	Run(ctx context.Context, messages io.Writer)
	Rouse()
	List() ([]delivery.Delivery, error)
	Choices(ctx context.Context, fingerprint string) ([]delivery.Choice, error)
	Attach(ctx context.Context, place, fingerprint string) error
	Detach(place string) error
	Now(place string) error
}

const (
	// outsideLimit bounds what a person asks Let's Encrypt or a DNS service, or has
	// looked up for them, and outsideWait how long one waits for the one before.
	outsideLimit = time.Minute
	outsideWait  = 5 * time.Second
	// maxNamesBody holds 25 names of the greatest length.
	maxNamesBody = 16 << 10
)

// work runs the renewals and the deliveries until halt is called, which returns once
// neither uses the vault any more.
func (g *gate) work(messages io.Writer) (halt func()) {
	ctx, stop := context.WithCancel(context.Background())
	var both sync.WaitGroup
	both.Go(func() { g.renewals.Run(ctx, messages) })
	both.Go(func() { g.deliveries.Run(ctx, messages) })
	return func() {
		stop()
		both.Wait()
	}
}

type renewalsOutput struct {
	// Held says that nothing goes out since a restore, until a person says so.
	Held bool `json:"held"`
	// Silent says that no alert goes to anybody, whatever fails.
	Silent      bool               `json:"silent"`
	Account     *accountOutput     `json:"account"`
	Places      []placeOutput      `json:"places"`
	Renewals    []renewalOutput    `json:"renewals"`
	Waiting     []waitingOutput    `json:"waiting"`
	Deliveries  []deliveryOutput   `json:"deliveries"`
	Revocations []revocationOutput `json:"revocations"`
}

// accountOutput is the account at Let's Encrypt. Address is what a CAA record names
// to let in this account alone.
type accountOutput struct {
	Terms   string    `json:"terms"`
	Agreed  time.Time `json:"agreed"`
	Address string    `json:"address"`
}

// placeOutput is where a DNS key is for. It never holds the key's secret.
type placeOutput struct {
	ID    string    `json:"id"`
	Kind  string    `json:"kind"` // desec, route53, azure or own
	Added time.Time `json:"added"`
	// Key names the key where it was made: the token's or the access key's ID, that of
	// the application, or the key's name at a DNS server.
	Key    string        `json:"key"`
	Server string        `json:"server,omitempty"`
	Grants []grantOutput `json:"grants"`
}

type grantOutput struct {
	Zone   string `json:"zone"`
	Record string `json:"record,omitempty"`
}

type renewalOutput struct {
	ID          string   `json:"id"`
	Names       []string `json:"names"`
	Certificate string   `json:"certificate,omitempty"`
	// Ours says that Rootwell got the certificate itself, and so can have it revoked.
	Ours bool `json:"ours,omitempty"`
	// Works says that something of it changes in a moment, and Step what is done.
	Works bool   `json:"works"`
	Step  string `json:"step,omitempty"`
	Trial bool   `json:"trial,omitempty"`
	// Proven is when the names were proven last, At when the next certificate is asked
	// for, Last when a try ended, and Next when another may begin.
	Proven  time.Time      `json:"proven,omitzero"`
	At      time.Time      `json:"at,omitzero"`
	Last    time.Time      `json:"last,omitzero"`
	Next    time.Time      `json:"next,omitzero"`
	Trouble *troubleOutput `json:"trouble,omitempty"`
}

type troubleOutput struct {
	Reason string `json:"reason"`
	Text   string `json:"text"`
	// Person says that it does not pass by itself.
	Person bool      `json:"person"`
	Since  time.Time `json:"since"`
}

type waitingOutput struct {
	Certificate string    `json:"certificate"`
	Before      string    `json:"before,omitempty"`
	Since       time.Time `json:"since"`
}

// revocationOutput is a certificate whose key somebody else may have.
type revocationOutput struct {
	Certificate string    `json:"certificate"`
	Names       []string  `json:"names"`
	Ends        time.Time `json:"ends"`
	// Waits says what keeps it from being revoked, and Asks that a person has to end that.
	Waits string `json:"waits,omitempty"`
	Asks  bool   `json:"asks,omitempty"`
	// Now says that a person does not want to wait until nothing uses it. Done is when it
	// was revoked, Text why the last try failed, and Next when another may begin.
	Now  bool      `json:"now,omitempty"`
	Done time.Time `json:"done,omitzero"`
	Text string    `json:"text,omitempty"`
	Next time.Time `json:"next,omitzero"`
}

type deliveryOutput struct {
	Place       string `json:"place"`
	Program     string `json:"program,omitempty"`
	Certificate string `json:"certificate"`
	// Done is the certificate that was put there last, At when, and Seen says that the
	// program was seen to show it.
	Done  string         `json:"done,omitempty"`
	At    time.Time      `json:"at,omitzero"`
	Seen  bool           `json:"seen,omitempty"`
	Waits bool           `json:"waits"`
	Next  time.Time      `json:"next,omitzero"`
	Fault *troubleOutput `json:"trouble,omitempty"`
}

func placeView(p renewal.Place) placeOutput {
	out := placeOutput{ID: p.ID, Added: p.Added, Grants: []grantOutput{}}
	switch {
	case p.DeSEC != nil:
		out.Kind, out.Key = "desec", p.DeSEC.TokenID
	case p.Route53 != nil:
		out.Kind, out.Key = "route53", p.Route53.AccessKey
	case p.Azure != nil:
		out.Kind, out.Key = "azure", p.Azure.App
	case p.Own != nil:
		out.Kind, out.Key, out.Server = "own", p.Own.Key, p.Own.Server
	}
	for _, grant := range p.Grants {
		out.Grants = append(out.Grants, grantOutput(grant))
	}
	return out
}

func renewalView(r renewal.Renewal, now time.Time) renewalOutput {
	out := renewalOutput{ID: r.ID, Names: r.Names, Certificate: r.Certificate, Works: r.Works(now),
		Proven: r.Proven, At: r.At, Last: r.Last, Next: r.Next}
	if r.Order != nil {
		out.Step, out.Trial = string(r.Order.Step), r.Order.Trial
	}
	if t := r.Trouble; t != nil {
		out.Trouble = &troubleOutput{Reason: string(t.Reason), Text: t.Reason.Text(t.Names), Person: t.Reason.NeedsPerson(), Since: t.Since}
	}
	return out
}

// renewalsState is everything Renewals shows. Nothing goes out for it.
func (g *gate) renewalsState() (renewalsOutput, error) {
	state, err := g.renewals.State()
	if err != nil {
		return renewalsOutput{}, err
	}
	delivered, err := g.deliveries.List()
	if err != nil {
		return renewalsOutput{}, err
	}
	out := renewalsOutput{Held: state.Held, Places: []placeOutput{}, Renewals: []renewalOutput{}, Waiting: []waitingOutput{}, Deliveries: []deliveryOutput{}, Revocations: []revocationOutput{}}
	// Settings that cannot be read are no reason to say that there are none.
	settings, _, err := g.alertStore.Settings()
	out.Silent = err == nil && settings.Email == nil && settings.Telegram == nil
	if a := state.Account; a.Address != "" {
		out.Account = &accountOutput{Terms: a.Terms, Agreed: a.Agreed, Address: a.Address}
	}
	for _, p := range state.Places {
		out.Places = append(out.Places, placeView(p))
	}
	now := g.now()
	for _, r := range state.Renewals {
		one := renewalView(r, now)
		one.Ours = state.Own[r.Certificate]
		out.Renewals = append(out.Renewals, one)
	}
	for _, r := range state.Revocations {
		one := revocationOutput{Certificate: r.Certificate, Names: r.Names, Ends: r.Ends, Now: r.Now, Done: r.Done, Text: r.Text(), Next: r.Next}
		if stands := state.Standing[r.Certificate]; !r.Now {
			one.Waits, one.Asks = stands.Text, stands.Asks
		}
		out.Revocations = append(out.Revocations, one)
	}
	for _, w := range state.Waiting {
		if !onItsWay(w.Certificate, delivered) {
			out.Waiting = append(out.Waiting, waitingOutput(w))
		}
	}
	for _, d := range delivered {
		one := deliveryOutput{Place: d.Place, Program: d.Program, Certificate: d.Certificate, Done: d.Done, At: d.At, Seen: d.Seen, Waits: d.Waits(), Next: d.Next}
		if t := d.Trouble; t != nil {
			one.Fault = &troubleOutput{Reason: string(t.Reason), Text: d.Text(), Person: t.Reason.Halts(), Since: t.Since}
		}
		out.Deliveries = append(out.Deliveries, one)
	}
	return out, nil
}

// onItsWay reports whether Rootwell is putting the certificate on its own server now.
// Nobody is asked to install it in those moments: it may be the only place.
func onItsWay(fingerprint string, delivered []delivery.Delivery) bool {
	return slices.ContainsFunc(delivered, func(d delivery.Delivery) bool {
		return d.Certificate == fingerprint && d.Waits() && d.Trouble == nil
	})
}

type pathOutput struct {
	Record string   `json:"record"`
	Names  []string `json:"names"`
	Leads  string   `json:"leads,omitempty"`
	Zone   string   `json:"zone,omitempty"`
	Host   string   `json:"host,omitempty"`
	// Servers are the names of the zone's name servers: they tell a person where it is.
	Servers []string `json:"servers,omitempty"`
	// Place is the DNS key that may write the proof there, or "". Text is then why one
	// that is for it cannot be used, or what in the DNS stands in its way.
	Place string `json:"place,omitempty"`
	Text  string `json:"text,omitempty"`
}

type needOutput struct {
	Zone    string            `json:"zone"`
	Host    string            `json:"host,omitempty"`
	Records []string          `json:"records"`
	Whole   bool              `json:"whole,omitempty"` // every record of the zone, and not these alone
	Place   string            `json:"place,omitempty"`
	Widen   bool              `json:"widen,omitempty"`
	Lines   map[string]string `json:"lines"`
}

type pathsOutput struct {
	Paths []pathOutput `json:"paths"`
	Needs []needOutput `json:"needs"`
	// Proofs is a domain for proofs alone that a saved key covers, or "": a CNAME into
	// it is all that any other name needs.
	Proofs string `json:"proofs,omitempty"`
}

// lookForPaths looks where the proofs of names would go, and what is missing for that.
// With the ID of a DNS key it says instead what a new one in its place has to write.
func (g *gate) lookForPaths(ctx context.Context, names []string, replace string) (pathsOutput, error) {
	look := func() (renewal.Found, error) { return g.renewals.Look(ctx, names) }
	if replace != "" {
		look = func() (renewal.Found, error) { return g.renewals.Anew(ctx, replace) }
	}
	found, err := look()
	if err != nil {
		return pathsOutput{}, err
	}
	out := pathsOutput{Paths: []pathOutput{}, Needs: []needOutput{}, Proofs: found.Proofs}
	for _, p := range found.Paths {
		out.Paths = append(out.Paths, pathOutput{Record: p.Record, Names: p.Names, Leads: p.Leads, Zone: p.Zone, Host: string(p.Host), Servers: p.Servers, Place: p.Place, Text: p.Text()})
	}
	for _, n := range found.Needs {
		out.Needs = append(out.Needs, needOutput{Zone: n.Zone, Host: string(n.Host), Records: append([]string{}, n.Records...), Whole: n.Whole, Place: n.Place, Widen: n.Widen, Lines: n.Lines})
	}
	return out, nil
}

// goOut waits for the turn of a question that leaves Rootwell: one at a time, however
// many pages are open. done passes the turn on.
func (g *gate) goOut(w http.ResponseWriter, r *http.Request) (ctx context.Context, done func(), ok bool) {
	timer := time.NewTimer(outsideWait)
	defer timer.Stop()
	select {
	case g.outside <- struct{}{}:
	case <-r.Context().Done():
		return nil, nil, false
	case <-timer.C:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Rootwell is asking something else already. Try again in a moment."})
		return nil, nil, false
	}
	// The answer may take longer than the server gives one, so it has its own limit.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(outsideLimit + stopGrace))
	ctx, cancel := context.WithTimeout(r.Context(), outsideLimit)
	return ctx, func() { cancel(); <-g.outside }, true
}

type renewalInput struct {
	ID          string        `json:"id"`
	Fingerprint string        `json:"fingerprint"`
	Names       []string      `json:"names"`
	Terms       string        `json:"terms"`
	Key         renewal.Given `json:"key"`
}

// renewalsEndpoint shows the renewals (GET /api/renewals) and what a new one needs
// (POST /api/renewals/terms and /paths), and changes them. Every change needs a fresh
// code: a stolen session gets no certificate, gives no DNS key, and silences nothing.
func (g *gate) renewalsEndpoint(w http.ResponseWriter, r *http.Request, s session, signedIn bool, act string) {
	if act == "" {
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		if !signedIn {
			http.Error(w, "sign in first", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("X-Rootwell-Request") != "1" || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, "request origin refused", http.StatusForbidden)
			return
		}
		state, err := g.renewalsState()
		if err != nil {
			renewalRefused(w, err)
			return
		}
		writeJSON(w, http.StatusOK, state)
		return
	}
	looks := []string{"/terms", "/paths"}
	calls := append([]string{"/agree", "/account-key", "/key"}, looks...)
	if !slices.Contains(append([]string{"/key/remove", "/on", "/get", "/off", "/now", "/installed", "/stolen", "/revoke", "/go-on"}, calls...), act) {
		http.NotFound(w, r)
		return
	}
	var in renewalInput
	if !g.changeOf(w, r, s, signedIn, &in, slices.Contains(looks, act)) {
		return
	}
	ctx := r.Context()
	if slices.Contains(calls, act) {
		var done func()
		var ok bool
		if ctx, done, ok = g.goOut(w, r); !ok {
			return
		}
		defer done()
		if !g.stillReady(r, s) {
			http.Error(w, "session no longer available", http.StatusUnauthorized)
			return
		}
	}
	var out any = map[string]string{}
	var err error
	id := func(id string, failed error) (any, error) { return map[string]string{"id": id}, failed }
	switch act {
	case "/terms":
		var terms string
		terms, err = g.renewals.Terms(ctx)
		out = map[string]string{"terms": terms}
	case "/paths":
		out, err = g.lookForPaths(ctx, in.Names, in.ID)
	case "/agree":
		err = g.renewals.Agree(ctx, in.Terms)
	case "/account-key":
		err = g.renewals.NewAccountKey(ctx)
	case "/key":
		var p renewal.Place
		p, err = g.renewals.Give(ctx, in.ID, in.Key)
		out = placeView(p)
	case "/key/remove":
		err = g.renewals.RemovePlace(in.ID)
	case "/on":
		out, err = id(g.renewals.TurnOn(in.Fingerprint))
	case "/get":
		out, err = id(g.renewals.Get(in.Names))
	case "/off":
		err = g.renewals.TurnOff(in.ID)
	case "/now":
		err = g.renewals.Now(in.ID)
	case "/installed":
		err = g.renewals.Installed(in.Fingerprint)
	case "/stolen":
		err = g.renewals.Stolen(in.ID)
	case "/revoke":
		err = g.renewals.Revoke(in.Fingerprint)
	case "/go-on":
		err = g.renewals.GoOn()
		g.deliveries.Rouse()
	}
	if err != nil {
		renewalRefused(w, err)
		return
	}
	if !g.stillReady(r, s) {
		http.Error(w, "session no longer available", http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// changeOf checks what every question and change of a person's needs, and reads it
// into in. look says that it changes nothing, and needs no fresh code.
func (g *gate) changeOf(w http.ResponseWriter, r *http.Request, s session, signedIn bool, in any, look bool) bool {
	if !signedIn {
		if r.Method != http.MethodPost {
			methodNotAllowed(w)
			return false
		}
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return false
	}
	if !g.post(w, r) || !readJSONWithin(w, r, in, maxNamesBody) {
		return false
	}
	if !look && !s.isFresh(g.now()) {
		needFresh(w)
		return false
	}
	return true
}

func renewalRefused(w http.ResponseWriter, err error) {
	if errors.Is(err, renewal.ErrUnavailable) || errors.Is(err, delivery.ErrUnavailable) {
		http.Error(w, "the renewals could not be read or kept", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusConflict, refusalOutput{renewal.Say(err), renewal.NeedsTerms(err)})
}

// refusalOutput is what a person reads, and whether agreeing to the terms of Let's
// Encrypt mends it.
type refusalOutput struct {
	Error string `json:"error"`
	Terms bool   `json:"terms,omitempty"`
}

type deliveryInput struct {
	Place       string `json:"place"`
	Fingerprint string `json:"fingerprint"`
}

type choicesOutput struct {
	// Ready says that the server was set up to take certificates.
	Ready  bool              `json:"ready"`
	Places []delivery.Choice `json:"places"`
}

// deliveriesEndpoint lists the places on this server a certificate may go to (POST
// /api/deliveries/places), and changes which ones it does. A change needs a fresh code:
// a certificate goes there with its key.
func (g *gate) deliveriesEndpoint(w http.ResponseWriter, r *http.Request, s session, signedIn bool, act string) {
	if !slices.Contains([]string{"places", "attach", "detach", "now"}, act) {
		http.NotFound(w, r)
		return
	}
	var in deliveryInput
	if !g.changeOf(w, r, s, signedIn, &in, act == "places") {
		return
	}
	out := any(map[string]string{})
	var err error
	switch act {
	case "places":
		var places []delivery.Choice
		places, err = g.deliveries.Choices(r.Context(), in.Fingerprint)
		out = choicesOutput{Ready: true, Places: append([]delivery.Choice{}, places...)}
		if errors.Is(err, delivery.ErrNobody) {
			out, err = choicesOutput{Places: []delivery.Choice{}}, nil
		}
	case "attach":
		err = g.deliveries.Attach(r.Context(), in.Place, in.Fingerprint)
	case "detach":
		err = g.deliveries.Detach(in.Place)
	case "now":
		err = g.deliveries.Now(in.Place)
	}
	switch {
	case errors.Is(err, delivery.ErrUnavailable):
		http.Error(w, "the deliveries could not be read or kept", http.StatusServiceUnavailable)
	case err != nil:
		writeJSON(w, http.StatusConflict, map[string]string{"error": delivery.Say(err)})
	case !g.stillReady(r, s):
		http.Error(w, "session no longer available", http.StatusUnauthorized)
	default:
		writeJSON(w, http.StatusOK, out)
	}
}
