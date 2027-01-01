package renewal

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/alerts"
	"github.com/denyfirst/rootwell/internal/certstore"
	"github.com/denyfirst/rootwell/internal/delivery"
	"github.com/denyfirst/rootwell/internal/desec"
	"github.com/denyfirst/rootwell/internal/publicinventory"
	"github.com/denyfirst/rootwell/internal/vault"
	"github.com/denyfirst/rootwell/internal/watchstore"
)

// line is a list of certificates that replaced each other: "a>b>c" are three.
func line(now time.Time, chain string, names, places []string) map[string]saved {
	out := map[string]saved{}
	all := strings.Split(chain, ">")
	for i, f := range all {
		c := saved{certstore.Kept{Record: publicinventory.Record{Fingerprint: f, DNSNames: names, Locations: places}, Automatic: i > 0}, now.Add(-60 * day), now.Add(time.Duration(30*(i+1)) * day)}
		if i+1 < len(all) {
			c.ReplacedBy = all[i+1]
		}
		out[f] = c
	}
	return out
}

func TestWhatCountsAsInstalled(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	one := []string{"shop.example.com"}
	for name, c := range map[string]struct {
		chain  string
		wait   wait
		names  []string
		places []string
		sites  string // what each website serves
		own    string // what Rootwell shows
		put    string // what is at each place on the server, "!" after one it had trouble with
		want   bool
	}{
		"nothing is seen":                      {chain: "a>b", names: one},
		"a website never seen":                 {chain: "a>b", names: one, sites: ","},
		"a website of something else":          {chain: "a>b", names: one, sites: "x"},
		"the website serves the new one":       {chain: "a>b", names: one, sites: "b", want: true},
		"it still serves the old one":          {chain: "a>b", names: one, sites: "a"},
		"one of two still does":                {chain: "a>b", names: one, sites: "b,a"},
		"one of two still does, first":         {chain: "a>b", names: one, sites: "a,b"},
		"both serve the new one":               {chain: "a>b", names: one, sites: "b,b", want: true},
		"a newer one than the next":            {chain: "a>b>c", names: one, sites: "c", want: true},
		"the next one, though not the newest":  {chain: "a>b>c", names: one, sites: "b", want: true},
		"one before the old one is served":     {chain: "z>a>b", names: one, sites: "b,z"},
		"the newest waits for its turn":        {chain: "z>a>b", names: one, sites: "a"},
		"used in as many places as are seen":   {chain: "a>b", names: one, places: []string{"web-1", "web-2"}, sites: "b,b", want: true},
		"used in more places than are seen":    {chain: "a>b", names: one, places: []string{"web-1", "web-2"}, sites: "b"},
		"used in a second place, by Rootwell":  {chain: "a>b", names: one, places: []string{"web-1", "web-2"}, sites: "b", own: "b", want: true},
		"Rootwell shows the new one":           {chain: "a>b", names: one, own: "b", want: true},
		"Rootwell shows the old one":           {chain: "a>b", names: one, own: "a"},
		"Rootwell shows the old one, one not":  {chain: "a>b", names: one, sites: "b", own: "a"},
		"Rootwell shows one before it":         {chain: "z>a>b", names: one, sites: "b", own: "z"},
		"Rootwell shows one of two names":      {chain: "a>b", names: []string{"a.example.com", "b.example.com"}, own: "b"},
		"Rootwell shows one of many names":     {chain: "a>b", names: []string{"*.example.com"}, own: "b"},
		"two names, and a website serves it":   {chain: "a>b", names: []string{"a.example.com", "b.example.com"}, sites: "b", own: "b", want: true},
		"Rootwell shows it, used in two":       {chain: "a>b", names: one, places: []string{"web-1", "web-2"}, own: "b"},
		"the first is served":                  {chain: "a", wait: wait{First: true}, names: one, sites: "a", want: true},
		"the first is not served":              {chain: "a", wait: wait{First: true}, names: one, sites: "x"},
		"Rootwell shows the first":             {chain: "a", wait: wait{First: true}, names: one, own: "a", want: true},
		"the first is used in more than seen":  {chain: "a", wait: wait{First: true}, names: one, places: []string{"web-1", "web-2"}, sites: "a"},
		"put on the server":                    {chain: "a>b", names: one, put: "b", want: true},
		"put there under many names":           {chain: "a>b", names: []string{"*.example.com"}, put: "b", want: true},
		"the old one is still there":           {chain: "a>b", names: one, put: "a"},
		"nothing was put there yet":            {chain: "a>b", names: one, put: "-"},
		"not put there, and a website has it":  {chain: "a>b", names: one, put: "a", sites: "b"},
		"not put there, and Rootwell shows it": {chain: "a>b", names: one, put: "-", own: "b"},
		"put there, and changed since":         {chain: "a>b", names: one, put: "b!", sites: "b"},
		"put at one of two places":             {chain: "a>b", names: one, put: "b,a"},
		"put at both":                          {chain: "a>b", names: one, places: []string{"web-1", "web-2"}, put: "b,b", want: true},
		"a place and its website count once":   {chain: "a>b", names: one, places: []string{"web-1", "web-2"}, put: "b", sites: "b"},
		"a place, and Rootwell itself":         {chain: "a>b", names: one, places: []string{"web-1", "web-2"}, put: "b", own: "b", want: true},
		"put there, and a website has the old": {chain: "a>b", names: one, put: "b", sites: "a"},
		"a place of something else":            {chain: "a>b", names: one, put: "x"},
		"something else had trouble":           {chain: "a>b", names: one, put: "x!", sites: "b", want: true},
		"the first is put there":               {chain: "a", wait: wait{First: true}, names: one, put: "a", want: true},
		"the first is not put there yet":       {chain: "a", wait: wait{First: true}, names: one, put: "-", sites: "a"},
		"the first of many names, by Rootwell": {chain: "a", wait: wait{First: true}, names: []string{"*.example.com"}, own: "a"},
	} {
		s := sight{certificates: line(now, c.chain, c.names, c.places)}
		w := c.wait
		w.Certificate, w.Since = "a", now
		var sites []watchstore.Site
		if c.sites != "" {
			for _, leaf := range strings.Split(c.sites, ",") {
				sites = append(sites, watchstore.Site{Target: "a website", Leaf: leaf})
			}
		}
		var delivered []delivery.Delivery
		for _, at := range strings.Split(c.put, ",") {
			done, trouble := strings.CutSuffix(at, "!")
			d := delivery.Delivery{Certificate: "b", Done: done}
			if len(s.certificates) == 1 {
				d.Certificate = "a"
			}
			if done == "x" {
				d.Certificate = "x"
			}
			if done == "-" {
				d.Done = ""
			}
			if trouble {
				d.Trouble = &delivery.Trouble{Reason: delivery.Changed}
			}
			if at != "" {
				delivered = append(delivered, d)
			}
		}
		if got := s.installed(w, sites, delivered, func(f string) bool { return f == c.own }); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestWhenNobodyHasToHearOfItAnyMore(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		chain string
		first bool
		also  string // waits as well
		later time.Duration
		byHim string // a person added it
		want  bool
	}{
		"it waits":                              {chain: "a>b"},
		"it was deleted":                        {chain: "b", want: true},
		"the new one was deleted":               {chain: "a", want: true},
		"the new one is gone, but for its name": {chain: "a>!", want: true},
		"a person put their own in its place":   {chain: "a>b", byHim: "b", want: true},
		"a person's own came in between":        {chain: "a>b>c", byHim: "b"},
		"the first waits":                       {chain: "a", first: true},
		"the first was replaced":                {chain: "a>b", first: true, want: true},
		"the first was deleted":                 {chain: "b", first: true, want: true},
		"it ended":                              {chain: "a>b", later: 31 * day},
		"it ended, and the next one waits":      {chain: "a>b>c", also: "b", later: 31 * day, want: true},
		"it ends, and the next one waits":       {chain: "a>b>c", also: "b", later: 29 * day},
		"it ended, and one before it waits":     {chain: "z>a>b", also: "z", later: 61 * day},
		"it ended 29 days ago":                  {chain: "a>b", later: 59 * day},
		"it ended 30 days ago":                  {chain: "a>b", later: 60 * day, want: true},
	} {
		s := sight{certificates: line(now, c.chain, []string{"shop.example.com"}, nil), waits: map[string]wait{}}
		delete(s.certificates, "!")
		if c.byHim != "" {
			his := s.certificates[c.byHim]
			his.Automatic = false
			s.certificates[c.byHim] = his
		}
		w := wait{Certificate: "a", First: c.first, Since: now}
		s.waits["a"] = w
		if c.also != "" {
			s.waits[c.also] = wait{Certificate: c.also, Since: now}
		}
		if got := s.over(w) || s.past(w, now.Add(c.later)); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// about are the certificates alerts hear of, by their fingerprints.
func (w *world) about(e *Engine) map[string]alerts.Certificate {
	w.t.Helper()
	all, err := e.Alerts()
	if err != nil {
		w.t.Fatal(err)
	}
	out := map[string]alerts.Certificate{}
	for _, c := range all {
		if _, twice := out[c.Fingerprint]; twice {
			w.t.Fatalf("%q is there twice", c.Fingerprint)
		}
		out[c.Fingerprint] = c
	}
	return out
}

// told are the subjects and texts a person got.
type told struct {
	sent alerts.Sent
	said []string
}

// mail tells what is due at the hour it is.
func (w *world) mail(e *Engine, p *told) {
	w.t.Helper()
	all, err := e.Alerts()
	if err != nil {
		w.t.Fatal(err)
	}
	due := alerts.Due(all, p.sent, w.now)
	if len(due) > 0 {
		subject, text := alerts.Compose(due, func(f string) string { return "#" + f })
		p.said = append(p.said, subject+"\n"+text)
	}
	p.sent = alerts.Remember(p.sent, due, all)
}

// look is how often a person is told in these tests. Rootwell does so every hour.
const look = 6 * time.Hour

// months lets e work for so long, and tells a person now and then what there is to tell.
func (w *world) months(e *Engine, p *told, long time.Duration, each func()) {
	w.t.Helper()
	end, hour := w.now.Add(long), w.now
	for w.now.Before(end) {
		pause, err := e.once(context.Background())
		if err != nil {
			w.t.Fatal(err)
		}
		if pause == idle {
			pause = look
		}
		w.now = w.now.Add(min(max(pause, soon), look))
		if w.now.Sub(hour) >= look {
			hour = w.now
			if each != nil {
				each()
			}
			w.mail(e, p)
		}
	}
}

func (p *told) want(t *testing.T, subjects ...string) {
	t.Helper()
	var got []string
	for _, s := range p.said {
		subject, _, _ := strings.Cut(s, "\n")
		got = append(got, strings.TrimPrefix(subject, "Rootwell: "))
	}
	if !slices.Equal(got, subjects) {
		t.Errorf("a person was told:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(subjects, "\n"))
	}
}

const shopName = "shop.example.com"

// A person installs each new certificate two days after they are told to: nothing else
// is ever said.
func TestAPersonWhoInstallsItHearsNothingElse(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.lead(shopName)
	e := w.engine()
	served := w.save(90*day, nil, "", shopName)
	w.ready(e)
	if _, err := e.TurnOn(served); err != nil {
		t.Fatal(err)
	}
	e.websites = func() ([]watchstore.Site, error) { return []watchstore.Site{{Target: shopName, Leaf: served}}, nil }
	var p told
	done := 0
	var since time.Time
	w.months(e, &p, 130*day, func() {
		switch {
		case len(p.said) == done:
			since = w.now
		case w.now.Sub(since) > 2*day:
			served, done = w.only(e).Certificate, len(p.said)
		}
	})
	if p.want(t, slices.Repeat([]string{"install the new certificate for " + shopName}, 2)...); w.issued != 2 || done != 2 {
		t.Errorf("%d certificates, %d of them installed", w.issued, done)
	}
	if waits := w.state(e).Waiting; len(waits) != 0 {
		t.Errorf("still waiting: %+v", waits)
	}
}

// Nobody installs it: the reminders of the old one go on to its end, though the new one
// renews itself meanwhile.
func TestRemindersOfTheOldOneGoOnUntilTheNewOneIsInUse(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.lead(shopName)
	e := w.engine()
	old := w.save(90*day, nil, "", shopName)
	w.ready(e)
	if _, err := e.TurnOn(old); err != nil {
		t.Fatal(err)
	}
	e.websites = func() ([]watchstore.Site, error) { return []watchstore.Site{{Target: shopName, Leaf: old}}, nil }
	var p told
	w.months(e, &p, 100*day, nil)
	first := w.only(e).Certificate
	p.want(t, "install the new certificate for "+shopName,
		shopName+" ends in 14 days, and its new certificate is not installed",
		shopName+" ends in 7 days, and its new certificate is not installed",
		shopName+" has expired, and its new certificate is not installed")
	if len(p.said) > 0 && (!strings.Contains(p.said[0], "#"+first) || !strings.Contains(p.said[0], "Used on: web-1\nOwner: Ada\n")) {
		t.Errorf("the first message:\n%s", p.said[0])
	}
	if waits := w.state(e).Waiting; len(waits) != 1 || waits[0].Before != old || waits[0].Certificate != first {
		t.Errorf("waiting: %+v", waits)
	}

	// Turning the renewal off does not install anything.
	if err := e.TurnOff(w.only(e).ID); err != nil {
		t.Fatal(err)
	}
	if a := w.about(e)[old].Automatic; a == nil || a.Newer == nil || a.Newer.Fingerprint != first || a.Renewal != "" {
		t.Errorf("after the renewal was turned off: %+v", a)
	}
	// It ends as one that is not reminded of, thirty days after its end.
	w.months(e, &p, 25*day, nil)
	if waits := w.state(e).Waiting; len(waits) != 0 || len(p.said) != 4 && len(p.said) != 5 {
		t.Errorf("thirty days after its end: %+v, %d messages", waits, len(p.said))
	}
	if _, there := w.about(e)[old]; there {
		t.Error("alerts still hear of it")
	}
}

// The DNS key is taken away: a person hears of it the next hour, and once.
func TestAKeyThatIsRefusedIsToldOf(t *testing.T) {
	t.Parallel()
	w, e, old := dueWorld(t)
	w.refuse = func(what string) error {
		if strings.HasPrefix(what, "add") {
			return desec.ErrToken
		}
		return nil
	}
	w.run(e, w.troubled(e))
	if tr := w.only(e).Trouble; tr.Reason != KeyRefused {
		t.Fatalf("the trouble: %+v", tr)
	}
	var p told
	w.months(e, &p, 7*time.Hour, nil)
	name := w.only(e).Names[0]
	if len(p.said) != 1 || !strings.Contains(p.said[0], "The DNS key is not accepted any more. Give Rootwell another on Renewals. Rootwell goes on once that is mended.") ||
		!strings.Contains(p.said[0], "#"+old) {
		t.Errorf("for %s was said: %q", name, p.said)
	}
	w.months(e, &p, 5*day, nil)
	for i, s := range p.said[min(1, len(p.said)):] {
		if !strings.Contains(s, " ends in ") {
			t.Errorf("message %d says nothing new:\n%s", i+2, s)
		}
	}
}

// Rootwell's own certificate needs nobody: Rootwell shows the new one from the moment it
// has it.
func TestTheCertificateRootwellShowsNeedsNobody(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.lead(shopName)
	e := w.engine()
	shown := w.save(90*day, nil, "", shopName)
	w.stays = func(f string) bool { return f == shown }
	w.came = func() {
		for was, ok := w.saved(shown); ok && was.ReplacedBy != ""; was, ok = w.saved(shown) {
			shown = was.ReplacedBy
		}
	}
	w.ready(e)
	if _, err := e.TurnOn(shown); err != nil {
		t.Fatal(err)
	}
	var p told
	w.months(e, &p, 70*day, func() {
		if w.only(e).Certificate != shown {
			t.Fatal("it shows an older one")
		}
	})
	if p.want(t); w.issued != 1 {
		t.Errorf("%d certificates", w.issued)
	}
	if waits := w.state(e).Waiting; len(waits) != 0 {
		t.Errorf("waiting: %+v", waits)
	}
}

// The first certificate for its names, installed by the word of a person.
func TestTheWordOfAPerson(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.lead(shopName)
	e := w.engine()
	w.ready(e)
	if _, err := e.Get([]string{shopName}); err != nil {
		t.Fatal(err)
	}
	if a := w.about(e)[""]; a.Name != shopName || a.Automatic == nil || a.Automatic.Renewal != w.only(e).ID || a.Automatic.Stopped != "" {
		t.Errorf("before it came: %+v", a)
	}
	var p told
	w.months(e, &p, 5*day, nil)
	first := w.only(e).Certificate
	p.want(t, "the certificate for "+shopName+" is here")
	if waits := w.state(e).Waiting; len(waits) != 1 || waits[0].Certificate != first || waits[0].Before != "" {
		t.Fatalf("waiting: %+v", waits)
	}
	for _, f := range []string{"", first[:10], strings.Repeat("AB:", 31) + "AB"} {
		if err := e.Installed(f); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q is installed: %v", f, err)
		}
	}
	if err := e.Installed(first); err != nil {
		t.Fatal(err)
	}
	if err := e.Installed(first); !errors.Is(err, ErrNotFound) || len(w.state(e).Waiting) != 0 {
		t.Errorf("a second time: %v", err)
	}
	if a := w.about(e)[first]; a.Automatic == nil || a.Automatic.Newer != nil || a.Automatic.Renewal == "" {
		t.Errorf("after it: %+v", a)
	}

	// Two renewals nobody installs, and then the newest: nothing waits any more.
	again := func() string {
		was := w.only(e)
		if err := e.Now(was.ID); err != nil {
			t.Fatal(err)
		}
		w.run(e, w.renewed(e, was.Certificate))
		w.now = w.now.Add(time.Hour)
		return w.only(e).Certificate
	}
	second := again()
	third := again()
	all := w.state(e).Waiting
	if len(all) != 2 || all[0].Before != first || all[1].Before != second || all[0].Certificate != third || all[1].Certificate != third {
		t.Fatalf("waiting: %+v", all)
	}
	for _, f := range []string{first, second} {
		if a := w.about(e)[f].Automatic; a == nil || a.Newer == nil || a.Newer.Fingerprint != third {
			t.Errorf("alerts hear of %+v", a)
		}
	}
	// The one before the newest was installed: only that one is reminded of now.
	if err := e.Installed(second); err != nil {
		t.Fatal(err)
	}
	if all = w.state(e).Waiting; len(all) != 1 || all[0].Before != second {
		t.Fatalf("waiting: %+v", all)
	}
	if err := e.Installed(second); !errors.Is(err, ErrNotFound) {
		t.Errorf("the one that waits is installed itself: %v", err)
	}
	if err := e.Installed(third); err != nil || len(w.state(e).Waiting) != 0 {
		t.Errorf("the newest: %v, %+v", err, w.state(e).Waiting)
	}

	// A person who puts a certificate of their own in the new one's place knows of it.
	w.now = w.now.Add(8 * day)
	fourth := again()
	if len(w.state(e).Waiting) != 1 {
		t.Fatalf("waiting: %+v", w.state(e).Waiting)
	}
	theirs := w.save(200*day, nil, fourth, shopName)
	if all := w.about(e); len(all) != 1 || all[theirs].Automatic == nil || all[theirs].Automatic.Newer != nil || all[theirs].Automatic.Renewal == "" {
		t.Errorf("after their own: %+v", all)
	}
	w.run(e, func() bool { return len(w.state(e).Waiting) == 0 })
}

// After a restore the renewals wait, and alerts say so; what was installed meanwhile is
// still seen.
func TestAlertsWhileRenewalsWait(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.lead(shopName)
	e := w.engine()
	old := w.save(90*day, nil, "", shopName)
	w.ready(e)
	if _, err := e.TurnOn(old); err != nil {
		t.Fatal(err)
	}
	if err := e.Hold(); err != nil {
		t.Fatal(err)
	}
	var p told
	w.months(e, &p, 65*day, nil)
	p.want(t, shopName+" ends in 30 days")
	if len(p.said) > 0 && !strings.Contains(p.said[0], heldText) {
		t.Errorf("it does not say why:\n%s", p.said[0])
	}
	if err := e.GoOn(); err != nil {
		t.Fatal(err)
	}
	w.run(e, w.renewed(e, old))
	if err := e.Hold(); err != nil {
		t.Fatal(err)
	}
	next := w.only(e).Certificate
	e.websites = func() ([]watchstore.Site, error) { return nil, errors.New("not read") }
	if a := w.about(e)[old].Automatic; a == nil || a.Newer == nil || a.Newer.Fingerprint != next {
		t.Errorf("websites that cannot be read: %+v", a)
	}
	e.websites = func() ([]watchstore.Site, error) { return []watchstore.Site{{Leaf: next}}, nil }
	if _, there := w.about(e)[old]; there {
		t.Error("alerts hear of the old one, before the engine took it off its list")
	}
	if waits := w.state(e).Waiting; len(waits) != 0 {
		t.Errorf("the page shows what nobody has to do any more: %+v", waits)
	}
	if len(w.listed(e)) != 1 {
		t.Error("alerts or the page changed the list")
	}
	if _, err := e.once(context.Background()); err != nil || len(w.listed(e)) != 0 {
		t.Errorf("it is still on the list: %v", err)
	}
}

// A person changes certificates while the renewals wait: alerts go by what there is now.
func TestAlertsGoByWhatAPersonDid(t *testing.T) {
	t.Parallel()
	w, e, old := dueWorld(t)
	w.refuse = func(what string) error {
		if strings.HasPrefix(what, "add") {
			return desec.ErrToken
		}
		return nil
	}
	w.run(e, w.troubled(e))
	id := w.only(e).ID
	if a := w.about(e)[old].Automatic; a == nil || a.Trouble == nil || a.Stopped != "" {
		t.Fatalf("a trouble: %+v", a)
	}
	if err := e.Hold(); err != nil {
		t.Fatal(err)
	}
	theirs := w.save(200*day, nil, old, shop...)
	if all := w.about(e); len(all) != 1 || all[theirs].Automatic == nil || all[theirs].Automatic.Renewal != id || all[theirs].Automatic.Trouble != nil || all[theirs].Automatic.Stopped == "" {
		t.Errorf("a certificate of their own: %+v", all)
	}
	// It has a renewal of its own already: that one counts, whatever leads there too.
	if _, err := e.TurnOn(theirs); err != nil {
		t.Fatal(err)
	}
	for range 20 { // the list is in no order
		if a := w.about(e)[theirs].Automatic; a == nil || a.Renewal == id || a.Renewal == "" {
			t.Fatalf("two renewals: %+v", a)
		}
	}
	for _, f := range []string{theirs, old} {
		_, generation, err := w.list.List()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.list.Delete(generation, f, true); err != nil {
			t.Fatal(err)
		}
	}
	if all := w.about(e); len(all) != 0 {
		t.Errorf("nothing is left, and alerts hear of %+v", all)
	}
}

// Records that cannot be read stop the renewals, and no reminder.
func TestRemindersWithoutTheRenewals(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{kindRenewal, kindWait, kindHold} {
		w := newWorld(t)
		w.lead(shopName)
		e := w.engine()
		old := w.save(90*day, nil, "", shopName)
		w.ready(e)
		if _, err := e.TurnOn(old); err != nil {
			t.Fatal(err)
		}
		id := e.v.Index(kindHold, kindHold)
		if kind != kindHold {
			id = newID()
		}
		if err := e.write(func(t *vault.Tx) error { return t.Put(kind, id, []byte(`{"since":1}`)) }); err != nil {
			t.Fatal(err)
		}
		if _, err := e.State(); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("%s: it was read: %v", kind, err)
		}
		if _, err := e.once(context.Background()); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: the engine went on: %v", kind, err)
		}
		var p told
		for range 95 {
			w.now = w.now.Add(day)
			w.mail(e, &p)
		}
		p.want(t, shopName+" ends in 30 days", shopName+" ends in 14 days", shopName+" ends in 7 days", shopName+" has expired")
		if len(p.said) > 0 && !strings.Contains(p.said[0], damagedText) {
			t.Errorf("%s: it does not say why:\n%s", kind, p.said[0])
		}
	}
}

func TestTheListOfWhatWaitsIsReadStrictly(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e := w.engine()
	old := w.save(90*day, nil, "", shopName)
	w.save(120*day, nil, old, shopName)
	good := fmt.Sprintf(`{"certificate":%q,"since":"2027-01-10T12:00:00Z"}`, old)
	for name, c := range map[string]struct {
		id, data string
		good     bool
	}{
		"as it is written":       {e.waitID(old), good, true},
		"under another one's ID": {e.waitID(old[:len(old)-2] + "00"), good, false},
		"an unknown field":       {e.waitID(old), strings.Replace(good, "{", `{"also":1,`, 1), false},
		"no time":                {e.waitID(old), fmt.Sprintf(`{"certificate":%q}`, old), false},
		"no certificate":         {e.waitID(""), `{"since":"2027-01-10T12:00:00Z"}`, false},
		"something after it":     {e.waitID(old), good + good, false},
	} {
		if err := e.write(func(t *vault.Tx) error { return t.Put(kindWait, c.id, []byte(c.data)) }); err != nil {
			t.Fatal(err)
		}
		if _, err := e.State(); c.good != (err == nil) {
			t.Errorf("%s: %v", name, err)
		}
		if err := e.write(func(t *vault.Tx) error { return t.Delete(kindWait, c.id) }); err != nil {
			t.Fatal(err)
		}
	}
}

// What was decided from an older look does not take off the list what came since.
func TestWhatCameSinceStaysOnTheList(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e := w.engine()
	old := w.save(90*day, nil, "", shopName)
	w.save(120*day, nil, old, shopName)
	is := wait{Certificate: old, Since: w.now}
	if err := e.write(func(t *vault.Tx) error { return put(t, kindWait, e.waitID(old), is) }); err != nil {
		t.Fatal(err)
	}
	for _, was := range []wait{{Certificate: old, First: true, Since: w.now}, {Certificate: old, Since: w.now.Add(-day)}, {Certificate: old[:len(old)-2] + "00", Since: w.now}} {
		if err := e.forget([]wait{was}); err != nil || len(w.listed(e)) != 1 {
			t.Errorf("%+v: %v, %+v", was, err, w.listed(e))
		}
	}
	if err := e.forget([]wait{is}); err != nil || len(w.listed(e)) != 0 {
		t.Errorf("itself: %v", err)
	}
}

// Alerts hear of what they always heard of, renewals or none.
func TestAlertsHearOfEveryCertificateThatIsTheNewest(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e := w.engine()
	alone := w.save(40*day, nil, "", "a.example.com")
	by := w.save(50*day, nil, "", "b.example.com")
	newer := w.save(80*day, nil, by, "b.example.com")
	shown := w.save(20*day, nil, "", "c.example.com")
	over := w.save(90*day, nil, shown, "c.example.com")
	w.stays = func(f string) bool { return f == shown }
	got := w.about(e)
	var all []string
	for f, c := range got {
		if all = append(all, f); c.Automatic != nil || c.Owner != "Ada" || !slices.Equal(c.Places, []string{"web-1"}) || !strings.HasSuffix(c.Name, ".example.com") {
			t.Errorf("it is told of %+v", c)
		}
	}
	want := []string{alone, newer, shown, over}
	slices.Sort(all)
	slices.Sort(want)
	if !slices.Equal(all, want) {
		t.Errorf("alerts hear of %d, not of %d", len(all), len(want))
	}
}

func TestEveryReasonHasItsWords(t *testing.T) {
	t.Parallel()
	four := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}
	seen := map[string]bool{}
	for r, text := range texts {
		said := r.Text(four)
		if seen[said] || strings.Contains(said, "%") || !strings.HasSuffix(text, ".") || strings.Contains(text, "\n") {
			t.Errorf("%s says %q", r, said)
		}
		seen[said] = true
		if strings.HasSuffix(said, " Rootwell goes on once that is mended.") != r.NeedsPerson() || strings.HasSuffix(said, " Rootwell tries again by itself.") == r.NeedsPerson() {
			t.Errorf("%s ends wrong: %q", r, said)
		}
		if strings.Contains(text, "%s") != strings.Contains(said, "a.example.com, b.example.com, c.example.com and 1 more") {
			t.Errorf("%s names %q", r, said)
		}
	}
	for r := range needPerson {
		if _, ok := texts[r]; !ok {
			t.Errorf("%s has no words", r)
		}
	}
	for _, k := range known {
		if _, ok := texts[k.reason]; !ok {
			t.Errorf("%s has no words", k.reason)
		}
	}
	if len(texts) != 23 || Reason("new").Text(nil) != Unknown.Text(nil) {
		t.Errorf("%d reasons have words", len(texts))
	}
	for _, c := range []struct {
		names []string
		want  string
	}{{nil, "its names"}, {four[:1], "a.example.com"}, {four[:3], "a.example.com, b.example.com, c.example.com"}} {
		if got := NameRefused.Text(c.names); !strings.HasPrefix(got, fmt.Sprintf("Let's Encrypt gives no certificate for %s. ", c.want)) {
			t.Errorf("%d names: %q", len(c.names), got)
		}
	}
}

// listed is the list as it is written, whatever is seen in use.
func (w *world) listed(e *Engine) map[string]wait {
	w.t.Helper()
	var all map[string]wait
	if err := e.read(func(t *vault.Tx) (err error) {
		all, err = e.waitList(t)
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	return all
}
