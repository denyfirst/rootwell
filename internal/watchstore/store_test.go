package watchstore

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/vault"
)

func newStore(t *testing.T) (*Store, *vault.Store) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the vault opens only in a private Linux directory")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key, err := vault.NewInstanceKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.Create(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	return New(v), v
}

func TestSitesAreAddedOnceAndUpToTheLimit(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.Add("shop.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add("shop.example"); !errors.Is(err, ErrWatched) {
		t.Fatalf("a site watched twice: %v", err)
	}
	for i := 1; i < MaxSites; i++ {
		if _, err := s.Add(fmt.Sprintf("site%d.example", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Add("one-more.example"); !errors.Is(err, ErrFull) {
		t.Fatalf("site %d: %v", MaxSites+1, err)
	}
	if err := s.Remove("shop.example"); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove("shop.example"); !errors.Is(err, ErrNotWatched) {
		t.Fatalf("removed twice: %v", err)
	}
	sites, err := s.List()
	if err != nil || len(sites) != MaxSites-1 || sites[0].Target != "site1.example" {
		t.Fatalf("list: %d %v", len(sites), err)
	}
}

func TestASiteIsDueEverySixHours(t *testing.T) {
	s, _ := newStore(t)
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	for _, target := range []string{"a.example", "b.example"} {
		if _, err := s.Add(target); err != nil {
			t.Fatal(err)
		}
	}
	if due, _ := s.Due(now); len(due) != 2 {
		t.Fatalf("new sites are due at once: %d", len(due))
	}
	if _, err := s.Record("a.example", Result{State: "verified", Leaf: "AA", NotAfter: "2027-01-01T00:00:00Z"}, now); err != nil {
		t.Fatal(err)
	}
	if due, _ := s.Due(now.Add(6*time.Hour - time.Minute)); len(due) != 1 || due[0].Target != "b.example" {
		t.Fatalf("checked under six hours ago: %+v", due)
	}
	if due, _ := s.Due(now.Add(6 * time.Hour)); len(due) != 2 || due[0].Target != "b.example" {
		t.Fatalf("the longest waiting first: %+v", due)
	}
}

func TestEachChangeIsToldOnce(t *testing.T) {
	s, _ := newStore(t)
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	if _, err := s.Add("shop.example"); err != nil {
		t.Fatal(err)
	}
	good := Result{State: "verified", Leaf: "AA", NotAfter: "2027-01-01T00:00:00Z"}
	steps := []struct {
		result  Result
		newCert bool
		problem bool
		quiet   bool
	}{
		// The first check tells nothing, even a problem: the person just saw it.
		{Result{State: "attention", Problems: []Problem{{"expires-soon", "Expires soon."}}, Leaf: "AA", NotAfter: "2027-01-01T00:00:00Z"}, false, false, true},
		{good, false, false, true},
		{good, false, false, true},
		// Unreachable: told once, with the certificate last seen kept.
		{Result{State: "unreachable", Problems: []Problem{{"unreachable", "Nothing answers on port 443."}}}, false, true, false},
		{Result{State: "unreachable", Problems: []Problem{{"unreachable", "Nothing answers on port 443."}}}, false, false, true},
		{good, false, false, true},
		// Renewed and installed: told once.
		{Result{State: "verified", Leaf: "BB", NotAfter: "2027-06-01T00:00:00Z"}, true, false, false},
		{Result{State: "verified", Leaf: "BB", NotAfter: "2027-06-01T00:00:00Z"}, false, false, true},
		// A broken chain on the same certificate: told once, then quiet.
		{Result{State: "failed", Problems: []Problem{{"missing-issuer", "The chain is incomplete."}}, Leaf: "BB", NotAfter: "2027-06-01T00:00:00Z"}, false, true, false},
		{Result{State: "failed", Problems: []Problem{{"missing-issuer", "The chain is incomplete."}}, Leaf: "BB", NotAfter: "2027-06-01T00:00:00Z"}, false, false, true},
	}
	for i, step := range steps {
		now = now.Add(Every)
		change, err := s.Record("shop.example", step.result, now)
		if err != nil {
			t.Fatal(err)
		}
		if step.quiet {
			if change != nil {
				t.Fatalf("step %d told %+v", i, change)
			}
			continue
		}
		if change == nil || change.NewCertificate != step.newCert || (len(change.Problems) == 1) != step.problem {
			t.Fatalf("step %d: %+v", i, change)
		}
		if step.newCert && change.PreviousEnd != "2027-01-01T00:00:00Z" {
			t.Fatalf("step %d: the previous end: %+v", i, change)
		}
		// A channel delivered it.
		if err := s.Told("shop.example", change.Key); err != nil {
			t.Fatal(err)
		}
	}
	sites, _ := s.List()
	if sites[0].Leaf != "BB" || sites[0].State != "failed" || sites[0].Since == "" || sites[0].Problem != "The chain is incomplete." {
		t.Fatalf("the site reads %+v", sites[0])
	}
	// A site removed while it was checked stays removed.
	if err := s.Remove("shop.example"); err != nil {
		t.Fatal(err)
	}
	if change, err := s.Record("shop.example", good, now); err != nil || change != nil {
		t.Fatalf("a removed site was recorded: %+v %v", change, err)
	}
	if sites, _ := s.List(); len(sites) != 0 {
		t.Fatal("a removed site came back")
	}
}

// A change no channel delivered is said again at the next check, the same
// way, until one does; then the site is quiet. Told marks only what the last
// check found.
func TestAChangeNotDeliveredIsToldAgain(t *testing.T) {
	s, _ := newStore(t)
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	if _, err := s.Add("shop.example"); err != nil {
		t.Fatal(err)
	}
	first := Result{State: "verified", Leaf: "AA", NotAfter: "2027-01-01T00:00:00Z"}
	renewed := Result{State: "verified", Leaf: "BB", NotAfter: "2027-06-01T00:00:00Z"}
	broken := Result{State: "failed", Problems: []Problem{{"missing-issuer", "The chain is incomplete."}}, Leaf: "BB", NotAfter: "2027-06-01T00:00:00Z"}
	check := func(r Result) *Change {
		t.Helper()
		now = now.Add(Every)
		change, err := s.Record("shop.example", r, now)
		if err != nil {
			t.Fatal(err)
		}
		return change
	}
	if change := check(first); change != nil {
		t.Fatalf("the first check told %+v", change)
	}
	for range 3 {
		change := check(renewed)
		if change == nil || !change.NewCertificate || len(change.Problems) != 0 || change.PreviousEnd != "2027-01-01T00:00:00Z" || change.Site.NotAfter != "2027-06-01T00:00:00Z" {
			t.Fatalf("a renewal not delivered: %+v", change)
		}
	}
	// A key that is not what the last check found, or one for a site removed,
	// marks nothing: the renewal is still said.
	if err := s.Told("shop.example", "BB|failed|missing-issuer"); err != nil {
		t.Fatal(err)
	}
	if err := s.Told("gone.example", "BB|verified|"); err != nil {
		t.Fatal(err)
	}
	change := check(renewed)
	if change == nil || !change.NewCertificate {
		t.Fatalf("a stale key marked the renewal told: %+v", change)
	}
	if err := s.Told("shop.example", change.Key); err != nil {
		t.Fatal(err)
	}
	if change := check(renewed); change != nil {
		t.Fatalf("a delivered renewal was told again: %+v", change)
	}
	for range 2 {
		change = check(broken)
		if change == nil || change.NewCertificate || !slices.Equal(change.Problems, []string{"The chain is incomplete."}) || change.Site.Problem != change.Problems[0] {
			t.Fatalf("a problem not delivered: %+v", change)
		}
	}
	if err := s.Told("shop.example", change.Key); err != nil {
		t.Fatal(err)
	}
	if change := check(broken); change != nil {
		t.Fatalf("a delivered problem was told again: %+v", change)
	}
	// A change that is gone before a channel delivered it is not said: only
	// the alert log has it (ADR 0114).
	other := Result{State: "failed", Problems: broken.Problems, Leaf: "CC", NotAfter: "2027-08-01T00:00:00Z"}
	if change := check(other); change == nil || !change.NewCertificate {
		t.Fatalf("another certificate: %+v", change)
	}
	if change := check(broken); change != nil {
		t.Fatalf("a change that was gone by the next check was said: %+v", change)
	}
}

// A site that has a problem already, and was told, can get another one on the
// same certificate. The new one is told, alone and once: here a server that
// sends a copy of the site's chain without its key, while the certificate ends
// soon anyway (ADR 0114).
func TestANewProblemIsToldOnASiteThatHasOneAlready(t *testing.T) {
	s, _ := newStore(t)
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	if _, err := s.Add("shop.example"); err != nil {
		t.Fatal(err)
	}
	soon, copied, name := Problem{"expires-soon", "It ends soon."}, Problem{"handshake-incomplete", "No key was seen."}, Problem{"hostname", "The name is wrong."}
	for i, step := range []struct {
		state    string
		problems []Problem
		told     string
	}{
		{"attention", []Problem{soon}, ""}, // the first check tells nothing
		{"attention", []Problem{copied, soon}, "No key was seen."},
		{"attention", []Problem{copied, soon}, ""},
		{"attention", []Problem{soon, copied}, ""}, // in another order
		{"attention", []Problem{soon}, ""},         // one is gone
		{"attention", []Problem{copied, soon}, "No key was seen."},
		{"failed", []Problem{name, copied, soon}, "The name is wrong."},
		{"failed", []Problem{name}, ""},
		{"attention", []Problem{soon, copied}, "It ends soon. No key was seen."},
		{"verified", nil, ""},
		{"attention", []Problem{soon}, "It ends soon."},
		// A check that did not pass and names nothing is not silent.
		{"failed", nil, "The check did not pass."},
		{"failed", nil, ""},
		{"attention", []Problem{soon}, "It ends soon."},
	} {
		now = now.Add(Every)
		// Told only at the second try: until then it is said the same way.
		for try := range 2 {
			change, err := s.Record("shop.example", Result{State: step.state, Problems: step.problems, Leaf: "AA", NotAfter: "2027-01-01T00:00:00Z"}, now)
			if err != nil {
				t.Fatal(err)
			}
			if (change != nil) != (step.told != "") {
				t.Fatalf("step %d, try %d: %+v", i, try, change)
			}
			if change == nil {
				break
			}
			if change.NewCertificate || strings.Join(change.Problems, " ") != step.told {
				t.Fatalf("step %d, try %d told %+v", i, try, change)
			}
			if try == 1 {
				if err := s.Told("shop.example", change.Key); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	// With another certificate, every problem it has is said beside it, one
	// told for the certificate before too.
	now = now.Add(Every)
	change, err := s.Record("shop.example", Result{State: "attention", Problems: []Problem{copied, soon}, Leaf: "BB", NotAfter: "2027-01-05T00:00:00Z"}, now)
	if err != nil || change == nil || !change.NewCertificate || len(change.Problems) != 2 {
		t.Fatalf("another certificate: %+v %v", change, err)
	}
	if sites, _ := s.List(); sites[0].Problem != "No key was seen." || !slices.Equal(sites[0].Codes, []string{"handshake-incomplete", "expires-soon"}) {
		t.Fatalf("the site reads %+v", sites[0])
	}
}

// A site an older version told a problem of has no list of what was told: the
// problem is said once more, then it is quiet.
func TestAnOlderToldProblemIsSaidOnceMore(t *testing.T) {
	s, v := newStore(t)
	old := `{"target":"shop.example","added_at":"2026-11-27T09:00:00Z","checked_at":"2026-11-27T15:00:00Z","state":"attention","problem":"It ends soon.","leaf":"AA","not_after":"2027-01-01T00:00:00Z","since":"2026-11-27T09:00:00Z","told":"AA|attention"}`
	if err := v.Update(func(t *vault.Tx) error {
		return t.Put(kind, v.Index(kind, "shop.example"), []byte(old))
	}); err != nil {
		t.Fatal(err)
	}
	result := Result{State: "attention", Problems: []Problem{{"expires-soon", "It ends soon."}}, Leaf: "AA", NotAfter: "2027-01-01T00:00:00Z"}
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	change, err := s.Record("shop.example", result, now)
	if err != nil || change == nil || change.NewCertificate || !slices.Equal(change.Problems, []string{"It ends soon."}) {
		t.Fatalf("after the update: %+v %v", change, err)
	}
	if err := s.Told("shop.example", change.Key); err != nil {
		t.Fatal(err)
	}
	if change, err := s.Record("shop.example", result, now.Add(Every)); err != nil || change != nil {
		t.Fatalf("said twice: %+v %v", change, err)
	}
}

// A record an older version wrote, with the name the site served, still opens;
// the name is dropped and never written again.
func TestAnOlderRecordWithTheServedNameStillOpens(t *testing.T) {
	s, v := newStore(t)
	old := `{"target":"shop.example","added_at":"2026-11-27T09:00:00Z","checked_at":"2026-11-27T15:00:00Z","state":"verified","leaf":"AA","leaf_name":"Sign in at https://evil.invalid","not_after":"2027-01-01T00:00:00Z","since":"2026-11-27T09:00:00Z","told":"AA|verified"}`
	if err := v.Update(func(t *vault.Tx) error {
		return t.Put(kind, v.Index(kind, "shop.example"), []byte(old))
	}); err != nil {
		t.Fatal(err)
	}
	sites, err := s.List()
	if err != nil || len(sites) != 1 || sites[0].Leaf != "AA" || sites[0].Told != "AA|verified" {
		t.Fatalf("an older record: %+v %v", sites, err)
	}
	if _, err := s.Record("shop.example", Result{State: "verified", Leaf: "AA", NotAfter: "2027-01-01T00:00:00Z"}, time.Date(2026, 11, 27, 21, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if err := v.View(func(t *vault.Tx) error {
		plain, _, err := t.Get(kind, v.Index(kind, "shop.example"))
		if err != nil {
			return err
		}
		if strings.Contains(string(plain), "leaf_name") || strings.Contains(string(plain), "evil.invalid") {
			return fmt.Errorf("the served name was written again: %s", plain)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestASiteRecordIsReadStrictly(t *testing.T) {
	s, v := newStore(t)
	if _, err := s.Add("shop.example"); err != nil {
		t.Fatal(err)
	}
	if err := v.Update(func(t *vault.Tx) error {
		return t.Put(kind, v.Index(kind, "other.example"), []byte(`{"target":"shop.example","added_at":"2026-11-27T09:00:00Z"}`))
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a record under another site's index was listed: %v", err)
	}
}
