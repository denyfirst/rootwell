package alerts

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var began = time.Date(2027, 1, 10, 9, 0, 0, 0, time.UTC)

// post is what one person was told, hour by hour, about what listed returns.
type post struct {
	sent  Sent
	told  []string // the subjects, each with the days since began
	texts []string
}

func (p *post) hourly(from, to time.Time, listed func(now time.Time) []Certificate) {
	for now := from; now.Before(to); now = now.Add(time.Hour) {
		all := listed(now)
		due := Due(all, p.sent, now)
		if len(due) > 0 {
			subject, text := Compose(due, func(f string) string { return "https://rootwell.test/#" + f })
			p.told = append(p.told, fmt.Sprintf("%d: %s", int(now.Sub(began)/day), strings.TrimPrefix(subject, "Rootwell: ")))
			p.texts = append(p.texts, text)
		}
		p.sent = Remember(p.sent, due, all)
	}
}

func (p *post) want(t *testing.T, told ...string) {
	t.Helper()
	if !slices.Equal(p.told, told) {
		t.Errorf("told:\n%s\nwant:\n%s", strings.Join(p.told, "\n"), strings.Join(told, "\n"))
	}
}

func shopFor(days int, a *Automatic) Certificate {
	return Certificate{Fingerprint: "AA", Name: "shop.test", NotAfter: began.Add(time.Duration(days) * day), Automatic: a}
}

func always(c Certificate) func(time.Time) []Certificate {
	return func(time.Time) []Certificate { return []Certificate{c} }
}

func TestACertificateThatRenewsItselfIsQuiet(t *testing.T) {
	for name, c := range map[string]struct {
		a    *Automatic
		told []string
	}{
		"by itself": {&Automatic{Renewal: "R"}, []string{
			"83: shop.test ends in 7 days, and is not renewed yet", "90: shop.test has expired, and is not renewed yet"}},
		"held": {&Automatic{Renewal: "R", Stopped: "It waits."}, []string{
			"60: shop.test ends in 30 days", "76: shop.test ends in 14 days", "83: shop.test ends in 7 days", "90: shop.test has expired"}},
		"held, with a trouble": {&Automatic{Renewal: "R", Stopped: "It waits.", Trouble: &Trouble{Reason: "key", Since: began, NeedsPerson: true}}, []string{
			"60: shop.test ends in 30 days", "76: shop.test ends in 14 days", "83: shop.test ends in 7 days", "90: shop.test has expired"}},
		"not by itself": {nil, []string{
			"60: shop.test ends in 30 days", "76: shop.test ends in 14 days", "83: shop.test ends in 7 days", "90: shop.test has expired"}},
	} {
		t.Run(name, func(t *testing.T) {
			var p post
			p.hourly(began, began.Add(100*day), always(shopFor(90, c.a)))
			p.want(t, c.told...)
		})
	}
}

// What only a person can mend is told at the next look, what may pass by itself after
// a day, and each once for as long as it lasts.
func TestARenewalThatFailsIsTold(t *testing.T) {
	hour := func(n int) time.Time { return began.Add(time.Duration(n) * time.Hour) }
	type spell struct {
		from, to int // hours
		reason   string
		person   bool
		since    int
	}
	for name, c := range map[string]struct {
		days   int
		spells []spell
		told   []string
	}{
		"a person is needed":       {60, []spell{{5, 500, "key", true, 5}}, []string{"0: shop.test could not be renewed"}},
		"it passes within a day":   {60, []spell{{5, 28, "down", false, 5}}, nil},
		"it lasts more than a day": {60, []spell{{5, 500, "down", false, 5}}, []string{"1: shop.test could not be renewed"}},
		"another reason in it": {60, []spell{{0, 48, "down", false, 0}, {48, 96, "key", true, 0}, {96, 500, "down", false, 0}},
			[]string{"1: shop.test could not be renewed", "2: shop.test could not be renewed"}},
		"again after it passed": {60, []spell{{0, 48, "key", true, 0}, {72, 100, "key", true, 72}},
			[]string{"0: shop.test could not be renewed", "3: shop.test could not be renewed"}},
		"until the end": {20, []spell{{0, 600, "key", true, 0}}, []string{"0: shop.test could not be renewed",
			"6: shop.test ends in 14 days, and could not be renewed", "13: shop.test ends in 7 days, and could not be renewed", "20: shop.test has expired, and could not be renewed"}},
		"a clock that was wrong": {60, []spell{{0, 48, "down", false, 9000}}, []string{"0: shop.test could not be renewed"}},
	} {
		t.Run(name, func(t *testing.T) {
			var p post
			p.hourly(began, hour(600), func(now time.Time) []Certificate {
				a := &Automatic{Renewal: "R"}
				for _, s := range c.spells {
					if !now.Before(hour(s.from)) && now.Before(hour(s.to)) {
						a.Trouble = &Trouble{Reason: s.reason, Text: "It is " + s.reason + ".", Since: hour(s.since), NeedsPerson: s.person}
					}
				}
				return []Certificate{shopFor(c.days, a)}
			})
			p.want(t, c.told...)
		})
	}
}

// A certificate that never came has no fingerprint and no end.
func TestOneThatNeverCameIsToldOf(t *testing.T) {
	first := func(id string, trouble *Trouble) Certificate {
		return Certificate{Name: id + ".test", Automatic: &Automatic{Renewal: id, Trouble: trouble}}
	}
	refused := &Trouble{Reason: "refused", Text: "It is refused.", Since: began, NeedsPerson: true}
	var p post
	p.hourly(began, began.Add(40*day), func(now time.Time) []Certificate {
		all := []Certificate{first("quiet", nil), first("one", refused)}
		if !now.Before(began.Add(2 * day)) {
			all = append(all, first("two", refused))
		}
		return all
	})
	p.want(t, "0: no certificate for one.test yet", "2: no certificate for two.test yet")
	if text := p.texts[0]; !strings.HasPrefix(text, "Rootwell could not get the certificate for one.test. It is refused.\n\n") || strings.Contains(text, "https://") {
		t.Errorf("the message:\n%s", text)
	}
}

func TestANewCertificateIsToldOfUntilItIsInstalled(t *testing.T) {
	waits := func(newer string, since time.Time) *Automatic {
		return &Automatic{Newer: &Newer{Fingerprint: newer, NotAfter: began.Add(120 * day), Since: since}}
	}
	for name, c := range map[string]struct {
		days int
		to   int
		list func(now time.Time) *Automatic
		told []string
	}{
		"never installed": {30, 40, func(time.Time) *Automatic { return waits("BB", began) }, []string{"0: install the new certificate for shop.test",
			"16: shop.test ends in 14 days, and its new certificate is not installed", "23: shop.test ends in 7 days, and its new certificate is not installed",
			"30: shop.test has expired, and its new certificate is not installed"}},
		"renewed long before the end": {60, 65, func(time.Time) *Automatic { return waits("BB", began) }, []string{"0: install the new certificate for shop.test",
			"46: shop.test ends in 14 days, and its new certificate is not installed", "53: shop.test ends in 7 days, and its new certificate is not installed",
			"60: shop.test has expired, and its new certificate is not installed"}},
		"renewed shortly before a step": {16, 20, func(time.Time) *Automatic { return waits("BB", began) }, []string{"0: install the new certificate for shop.test",
			"9: shop.test ends in 7 days, and its new certificate is not installed", "16: shop.test has expired, and its new certificate is not installed"}},
		"renewed the day before the end": {1, 5, func(time.Time) *Automatic { return waits("BB", began) }, []string{"0: install the new certificate for shop.test",
			"1: shop.test has expired, and its new certificate is not installed"}},
		"renewed after the end": {-1, 5, func(time.Time) *Automatic { return waits("BB", began) }, []string{"0: install the new certificate for shop.test"}},
		"renewed once more": {40, 20, func(now time.Time) *Automatic {
			if now.Before(began.Add(10 * day)) {
				return waits("BB", began)
			}
			return waits("CC", began)
		}, []string{"0: install the new certificate for shop.test", "10: install the new certificate for shop.test"}},
		"the new one was deleted": {25, 30, func(now time.Time) *Automatic {
			if now.Before(began.Add(4 * day)) {
				return waits("BB", began)
			}
			return nil
		}, []string{"0: install the new certificate for shop.test", "11: shop.test ends in 14 days", "18: shop.test ends in 7 days", "25: shop.test has expired"}},
		"the first with its names": {90, 80, func(time.Time) *Automatic { a := waits("AA", began); a.Renewal = "R"; return a },
			[]string{"0: the certificate for shop.test is here"}},
		"a clock that was wrong": {60, 10, func(time.Time) *Automatic { return waits("BB", began.Add(400*day)) }, []string{"0: install the new certificate for shop.test"}},
	} {
		t.Run(name, func(t *testing.T) {
			var p post
			p.hourly(began, began.Add(time.Duration(c.to)*day), func(now time.Time) []Certificate { return []Certificate{shopFor(c.days, c.list(now))} })
			p.want(t, c.told...)
		})
	}
	// Not in the first hour: what Rootwell can do with it by itself is done by then.
	c := shopFor(30, waits("BB", began))
	if due := Due([]Certificate{c}, Sent{}, began.Add(59*time.Minute)); len(due) != 0 {
		t.Errorf("after 59 minutes: %+v", due)
	}
	if due := Due([]Certificate{c}, Sent{}, began.Add(time.Hour)); len(due) != 1 || !due[0].Fresh {
		t.Errorf("after an hour: %+v", due)
	}
}

// A clock that is set back repeats nothing.
func TestAClockThatGoesBackRepeatsNothing(t *testing.T) {
	key := &Trouble{Reason: "key", Text: "It is refused.", Since: began, NeedsPerson: true}
	for name, a := range map[string]*Automatic{
		"any":           nil,
		"held":          {Renewal: "R", Stopped: "It waits."},
		"failing":       {Renewal: "R", Trouble: key},
		"not installed": {Newer: &Newer{Fingerprint: "BB", NotAfter: began.Add(90 * day), Since: began}},
	} {
		all := []Certificate{shopFor(40, a)}
		sent := Sent{}
		for now := began.Add(day); now.Before(began.Add(34 * day)); now = now.Add(day) {
			sent = Remember(sent, Due(all, sent, now), all)
		}
		if sent["AA"].Step != 7 {
			t.Fatalf("%s: remembered %+v", name, sent)
		}
		for now := began.Add(day); now.Before(began.Add(34 * day)); now = now.Add(day) {
			if due := Due(all, sent, now); len(due) != 0 {
				t.Errorf("%s: %d days after the start it is told again: %+v", name, int(now.Sub(began)/day), due[0].Told)
			}
		}
	}
}

// Two that wait for the same new certificate are one thing to do.
func TestOneThingToInstallIsSaidOnce(t *testing.T) {
	newer := &Automatic{Newer: &Newer{Fingerprint: "CC", NotAfter: began.Add(90 * day), Since: began.Add(-day)}}
	other := &Automatic{Newer: &Newer{Fingerprint: "DD", NotAfter: began.Add(90 * day), Since: began.Add(-day)}}
	all := []Certificate{
		{Fingerprint: "BB", Name: "shop.test", NotAfter: began.Add(40 * day), Automatic: newer},
		{Fingerprint: "AA", Name: "shop.test", NotAfter: began.Add(5 * day), Automatic: newer},
	}
	due := Due(all, Sent{}, began)
	subject, text := Compose(due, none)
	if len(due) != 2 || subject != "Rootwell: install the new certificate for shop.test" || !strings.Contains(text, "Do it before 15 Jan 2027") || strings.Count(text, "shop.test") != 1 {
		t.Errorf("%d are due:\n%s\n%s", len(due), subject, text)
	}
	if sent := Remember(Sent{}, due, all); sent["AA"].Newer != "CC" || sent["BB"].Newer != "CC" || len(Due(all, sent, began)) != 0 {
		t.Errorf("remembered: %+v", sent)
	}
	all[0].Automatic = other
	if subject, _ := Compose(Due(all, Sent{}, began), none); subject != "Rootwell: 2 certificates need attention" {
		t.Errorf("two new certificates: %s", subject)
	}
}

func TestWhatAPersonReadsOfARenewal(t *testing.T) {
	newer := func(n Newer) *Automatic {
		n.NotAfter = began.Add(90 * day)
		return &Automatic{Newer: &n}
	}
	trouble := &Automatic{Renewal: "R", Trouble: &Trouble{Reason: "key", Text: "The key is refused.\nGive another.", Since: began, NeedsPerson: true}}
	const (
		after = "\n\nRootwell writes when a certificate comes close to its end, and when a renewal needs you."
		say   = "\nOnce it is installed, say so in Rootwell, on that certificate. Then these reminders end." + after
		used  = "Used on: web-1, web-2\nOwner: Ada\nhttps://rootwell.test/#"
	)
	for name, c := range map[string]struct {
		alert         Alert
		subject, text string
	}{
		"renewed": {Alert{Certificate: shopFor(30, newer(Newer{Fingerprint: "BB"})), Step: 30, DaysLeft: 30, Fresh: true},
			"install the new certificate for shop.test",
			"The new certificate for shop.test is here, good until 10 Apr 2027.\nNow it has to be installed on the server that uses it.\nDo it before 9 Feb 2027, when the one in use ends.\n" + used + "BB" + say},
		"renewed, and shown by Rootwell": {Alert{Certificate: shopFor(30, newer(Newer{Fingerprint: "BB", Shown: true})), Step: 30, DaysLeft: 30, Fresh: true},
			"install the new certificate for shop.test",
			"The new certificate for shop.test is here, good until 10 Apr 2027.\nNow it has to be installed on every other server that uses it: Rootwell's own pages show it already.\nDo it before 9 Feb 2027, when the one in use ends.\n" + used + "BB" + say},
		"renewed too late": {Alert{Certificate: shopFor(-1, newer(Newer{Fingerprint: "BB"})), Step: 0, Fresh: true},
			"install the new certificate for shop.test",
			"The new certificate for shop.test is here, good until 10 Apr 2027.\nNow it has to be installed on the server that uses it.\nThe one before it expired on 9 Jan 2027.\n" + used + "BB" + say},
		"not installed": {Alert{Certificate: shopFor(7, newer(Newer{Fingerprint: "BB"})), Step: 7, DaysLeft: 7},
			"shop.test ends in 7 days, and its new certificate is not installed",
			"shop.test ends in 7 days, on 17 Jan 2027.\nIts new certificate, good until 10 Apr 2027, is not installed yet, as far as Rootwell knows.\n" + used + "BB" + say},
		"not installed, and over": {Alert{Certificate: shopFor(0, newer(Newer{Fingerprint: "BB"})), Step: 0},
			"shop.test has expired, and its new certificate is not installed",
			"shop.test expired on 10 Jan 2027.\nIts new certificate, good until 10 Apr 2027, is not installed yet, as far as Rootwell knows.\n" + used + "BB" + say},
		"not put on the server": {Alert{Certificate: shopFor(30, newer(Newer{Fingerprint: "BB", Shown: true, Undelivered: "nginx did not take it."})), Step: 30, DaysLeft: 30, Fresh: true},
			"install the new certificate for shop.test",
			"The new certificate for shop.test is here, good until 10 Apr 2027.\nRootwell could not install it on its own server yet. nginx did not take it.\nDo it before 9 Feb 2027, when the one in use ends.\n" + used + "BB\nThese reminders end once it is there." + after},
		"not put on the server, and close to the end": {Alert{Certificate: shopFor(7, newer(Newer{Fingerprint: "BB", Undelivered: "nginx did not take it."})), Step: 7, DaysLeft: 7},
			"shop.test ends in 7 days, and its new certificate is not installed",
			"shop.test ends in 7 days, on 17 Jan 2027.\nIts new certificate, good until 10 Apr 2027, is not installed yet, as far as Rootwell knows.\nRootwell could not install it on its own server yet. nginx did not take it.\n" + used + "BB\nThese reminders end once it is there." + after},
		"the first, not put on the server": {Alert{Certificate: shopFor(90, newer(Newer{Fingerprint: "AA", Undelivered: "nginx did not take it."})), Step: never, DaysLeft: 90, Fresh: true},
			"the certificate for shop.test is here",
			"The certificate for shop.test is here, good until 10 Apr 2027.\nRootwell could not install it on its own server yet. nginx did not take it.\n" + used + "AA\nThese reminders end once it is there." + after},
		"the first": {Alert{Certificate: shopFor(90, newer(Newer{Fingerprint: "AA"})), Step: never, DaysLeft: 90, Fresh: true},
			"the certificate for shop.test is here",
			"The certificate for shop.test is here, good until 10 Apr 2027.\nNow it has to be installed on the server that uses it.\n" + used + "AA" + say},
		"failed": {Alert{Certificate: shopFor(60, trouble), Step: never, DaysLeft: 60},
			"shop.test could not be renewed",
			"shop.test could not be renewed. The key is refused. Give another.\nIt ends in 60 days, on 11 Mar 2027.\n" + used + "AA" + after},
		"failed, a day before the end": {Alert{Certificate: shopFor(1, trouble), Step: 7, DaysLeft: 1},
			"shop.test ends tomorrow, and could not be renewed",
			"shop.test could not be renewed. The key is refused. Give another.\nIt ends tomorrow, on 11 Jan 2027.\n" + used + "AA" + after},
		"failed, and over": {Alert{Certificate: shopFor(0, trouble), Step: 0},
			"shop.test has expired, and could not be renewed",
			"shop.test could not be renewed. The key is refused. Give another.\nIt expired on 10 Jan 2027.\n" + used + "AA" + after},
		"late": {Alert{Certificate: shopFor(7, &Automatic{Renewal: "R"}), Step: 7, DaysLeft: 7},
			"shop.test ends in 7 days, and is not renewed yet",
			"shop.test ends in 7 days, on 17 Jan 2027.\nRootwell renews it by itself, but has not done so yet.\n" + used + "AA" + after},
		"held": {Alert{Certificate: shopFor(30, &Automatic{Renewal: "R", Stopped: "Renewals wait."}), Step: 30, DaysLeft: 30},
			"shop.test ends in 30 days",
			"shop.test ends in 30 days, on 9 Feb 2027.\n" + used + "AA\nRenewals wait." + after},
		"any other": {Alert{Certificate: shopFor(30, nil), Step: 30, DaysLeft: 30},
			"shop.test ends in 30 days",
			"shop.test ends in 30 days, on 9 Feb 2027.\n" + used + "AA\n\nRootwell sends this 30, 14 and 7 days before a certificate ends, and on the day it ends."},
	} {
		c.alert.Certificate.Places, c.alert.Certificate.Owner = []string{"web-1", "web-2"}, "Ada"
		subject, text := Compose([]Alert{c.alert}, func(f string) string { return "https://rootwell.test/#" + f })
		if subject != "Rootwell: "+c.subject || text != c.text {
			t.Errorf("%s: %s\n%s\nwant %s\n%s", name, subject, text, c.subject, c.text)
		}
	}
}

// What is remembered of a certificate that has nothing to do with renewals is written
// as it always was.
func TestWhatIsRememberedStaysAsItWas(t *testing.T) {
	c := shopFor(30, nil)
	sent := Remember(Sent{}, Due([]Certificate{c}, Sent{}, began), []Certificate{c})
	written, err := json.Marshal(sent)
	if err != nil || string(written) != `{"AA":{"step":30,"not_after":"2027-02-09T09:00:00Z"}}` {
		t.Errorf("written: %s %v", written, err)
	}
	full := Sent{"AA": {Step: 14, NotAfter: began, Newer: "BB", Since: began, Reasons: []string{"key", "down"}}}
	var back Sent
	if written, err = json.Marshal(full); err != nil || strict(written, &back) != nil || !back["AA"].same(full["AA"]) || !back["AA"].NotAfter.Equal(began) {
		t.Errorf("read back: %+v from %s", back, written)
	}
}

// The longest that can be said fits into what Telegram is sent. The sentences about a
// renewal are of Rootwell and of names in the DNS, the rest is of anybody.
func TestTheLongestOfARenewalIsBounded(t *testing.T) {
	long := strings.Repeat(string(rune(0x1F512)), 5000)
	var due []Alert
	for i := range 30 {
		c := Certificate{Fingerprint: fmt.Sprint(i), Name: long, Owner: long, Places: []string{long, long, long, long}, NotAfter: began.Add(60 * day),
			Automatic: &Automatic{Renewal: "R", Trouble: &Trouble{Reason: "key", Text: strings.Repeat("x", 5000), NeedsPerson: true}}}
		if i%2 == 1 {
			c.Automatic = &Automatic{Renewal: "R", Stopped: strings.Repeat("x", 5000)}
		}
		due = append(due, Alert{Certificate: c, Step: 14, DaysLeft: 14})
	}
	subject, text := Compose(due, none)
	parts := telegramParts(subject + "\n\n" + text)
	if !strings.Contains(parts[len(parts)-1], "and when a renewal needs you.") || !strings.Contains(text, "\nAnd 20 more. Certificates lists them all.\n") {
		t.Errorf("%d parts, %d characters", len(parts), len([]rune(text)))
	}
}
