package watchstore

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// step is one check in a story: what it found, and whether the alert arrived.
type step struct {
	leaf     string // "" when the check saw no certificate
	problems string // one letter for each
	lost     bool
	said     string // what the alert says; "" for silence
}

func (s step) result() Result {
	r := Result{State: "attention", Leaf: s.leaf, NotAfter: "2027-01-01T00:00:00Z"}
	switch {
	case s.leaf == "":
		return Result{State: Unreachable, Problems: []Problem{{Unreachable, "U"}}}
	case s.problems == "":
		r.State = "verified"
	}
	for _, letter := range s.problems {
		r.Problems = append(r.Problems, Problem{strings.ToLower(string(letter)), string(letter)})
	}
	return r
}

// next is what one check does to a site, and what is said about it.
func (s step) next(site Site, now time.Time) (Site, string) {
	site, change := checked(site, s.result(), now)
	if change == nil {
		return site, ""
	}
	said := strings.Join(change.Problems, "")
	if change.NewCertificate {
		said = strings.TrimSpace("new " + said)
	}
	if !s.lost {
		// As Told does.
		if told(site) != change.Key {
			panic("the key is not what the site's last check found")
		}
		site.Told = change.Key
	}
	return site, said
}

// Stories of one site, check by check: what is told, and that a missed answer
// makes no old problem news again (ADR 0115).
func TestWhatIsToldOfASiteCheckByCheck(t *testing.T) {
	const lost = true
	for name, story := range map[string][]step{
		"no answer between":              {{"1", "", false, ""}, {"1", "A", false, "A"}, {"", "", false, "U"}, {"1", "A", false, ""}, {"", "", false, "U"}, {"1", "A", false, ""}, {"1", "", false, ""}, {"1", "A", false, "A"}},
		"no answer twice":                {{"1", "A", false, ""}, {"", "", false, "U"}, {"", "", false, ""}, {"1", "A", false, ""}, {"1", "", false, ""}, {"", "", false, "U"}},
		"gone while there was no answer": {{"1", "A", false, ""}, {"", "", false, "U"}, {"1", "", false, ""}, {"1", "A", false, "A"}},
		"another one after no answer":    {{"1", "A", false, ""}, {"", "", false, "U"}, {"1", "AB", false, "B"}, {"1", "AB", false, ""}},
		"no answer, and the alert lost":  {{"1", "A", false, ""}, {"", "", lost, "U"}, {"1", "A", false, ""}, {"", "", lost, "U"}, {"", "", false, "U"}, {"1", "A", false, ""}},
		// A is gone while B's alert is lost, then both are there.
		"gone while an alert is lost": {{"1", "", false, ""}, {"1", "A", false, "A"}, {"1", "B", lost, "B"}, {"1", "AB", false, "AB"}, {"1", "BA", false, ""}},
		"never told, then no answer":  {{"1", "", false, ""}, {"1", "A", lost, "A"}, {"", "", false, "U"}, {"1", "A", false, "A"}},
		// The other certificate's problems are its own, also behind an outage.
		"another certificate, then no answer":       {{"1", "A", false, ""}, {"2", "A", lost, "new A"}, {"", "", false, "new U"}, {"2", "A", false, "A"}, {"2", "A", false, ""}},
		"another certificate behind the outage":     {{"1", "A", false, ""}, {"", "", false, "U"}, {"2", "A", false, "new A"}, {"2", "A", false, ""}},
		"back to the old one before it was told":    {{"1", "A", false, ""}, {"2", "", lost, "new"}, {"1", "A", false, ""}},
		"no answer at first":                        {{"", "", false, ""}, {"1", "A", false, "A"}, {"", "", false, "U"}, {"1", "A", false, ""}},
		"no answer at first, and an alert lost":     {{"", "", false, ""}, {"1", "A", lost, "A"}, {"", "", false, "U"}, {"1", "A", false, "A"}},
		"two problems, one gone, one lost, as said": {{"1", "AB", false, ""}, {"1", "BC", lost, "C"}, {"1", "ABC", false, "AC"}},
	} {
		site, now := Site{Target: "shop.example"}, time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
		for i, s := range story {
			var said string
			now = now.Add(Every)
			if site, said = s.next(site, now); said != s.said {
				t.Errorf("%s, check %d: said %q, want %q", name, i+1, said, s.said)
				break
			}
		}
	}
}

// person is what somebody knows who reads every alert that arrives: which
// certificate the site serves, and which of its problems. They forget a
// problem once a check that saw the certificate did not find it.
type person struct {
	leaf  string
	knows map[string]bool
}

// Every story of up to five checks, over seven states of a site and alerts
// that arrive or are lost, against that person: each is told exactly what
// they do not know.
func TestAPersonIsToldExactlyWhatTheyDoNotKnow(t *testing.T) {
	states := []step{{leaf: "1"}, {leaf: "1", problems: "A"}, {leaf: "1", problems: "B"}, {leaf: "1", problems: "AB"}, {}, {leaf: "2"}, {leaf: "2", problems: "A"}}
	stories := 0
	var walk func(site Site, p person, path string, left int)
	walk = func(site Site, p person, path string, left int) {
		if left == 0 {
			stories++
			return
		}
		for _, state := range states {
			for _, lost := range []bool{false, true} {
				if t.Failed() || (site.CheckedAt == "" && lost) {
					continue
				}
				state.lost = lost
				found := strings.Split(state.problems, "")
				if state.leaf == "" {
					found = []string{"U"}
				}
				leaf := state.leaf
				if leaf == "" {
					leaf = site.Leaf // the one last seen
				}
				want, first := "", site.CheckedAt == ""
				fresh := p.leaf != "" && leaf != p.leaf
				for _, problem := range found {
					if fresh || !p.knows[problem] {
						want += problem
					}
				}
				if fresh {
					want = strings.TrimSpace("new " + want)
				}
				if first {
					want = ""
				}
				after := person{leaf: p.leaf, knows: map[string]bool{}}
				for problem := range p.knows {
					// Behind an outage nothing is seen to be gone. While another
					// certificate waits to be told, the old one's are kept.
					if slices.Contains(found, problem) || state.leaf == "" || fresh {
						after.knows[problem] = true
					}
				}
				// With nothing to say, what a check found is where it starts from.
				if !lost || want == "" {
					if fresh {
						after.knows = map[string]bool{}
					}
					after.leaf = leaf
					for _, problem := range found {
						if problem != "" {
							after.knows[problem] = true
						}
					}
				}
				at := fmt.Sprintf("%s %s%s", path, state.leaf+state.problems, map[bool]string{true: "(lost)"}[lost])
				next, said := state.next(site, time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC))
				if said != want {
					t.Errorf("%s: said %q, want %q", at, said, want)
					return
				}
				walk(next, after, at, left-1)
			}
		}
	}
	walk(Site{Target: "shop.example"}, person{knows: map[string]bool{}}, "", 5)
	if stories < 200_000 && !t.Failed() {
		t.Fatalf("only %d stories", stories)
	}
}

// Two certificates with the same problem are two problems, and one sentence.
func TestTheSameProblemOfAnotherCertificateIsTold(t *testing.T) {
	soon := func(names ...string) Result {
		r := Result{State: "attention", Leaf: "1", NotAfter: "2027-01-01T00:00:00Z"}
		for _, name := range names {
			r.Problems = append(r.Problems, Problem{"expires-soon:" + name, "An issuer certificate expires soon."})
		}
		return r
	}
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	site, _ := checked(Site{Target: "shop.example"}, Result{State: "verified", Leaf: "1"}, now)
	for i, tc := range []struct {
		names []string
		told  bool
	}{{[]string{"0A"}, true}, {[]string{"0A"}, false}, {[]string{"0A", "0B"}, true}, {[]string{"0B"}, false}, {[]string{"0C", "0D"}, true}, {[]string{"0D", "0C"}, false}} {
		var change *Change
		site, change = checked(site, soon(tc.names...), now.Add(time.Duration(i+1)*Every))
		if (change != nil) != tc.told || change != nil && len(change.Problems) != 1 {
			t.Fatalf("check %d: %+v", i+1, change)
		}
		if change != nil {
			site.Told = change.Key
		}
	}
}
