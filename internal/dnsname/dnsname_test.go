package dnsname

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestCertificateTakesPublicNamesAlone(t *testing.T) {
	for name, want := range map[string]bool{
		"example.com":                        true,
		"shop.example.com":                   true,
		"*.example.com":                      true,
		"xn--bcher-kva.example":              true,
		"1.example.com":                      true,
		"example":                            false,
		"":                                   false,
		"*":                                  false,
		"*.":                                 false,
		"*.com":                              false,
		"*.*.example.com":                    false,
		"a.*.example.com":                    false,
		"Example.com":                        false,
		"example.com.":                       false,
		".example.com":                       false,
		"a..example.com":                     false,
		"-a.example.com":                     false,
		"a-.example.com":                     false,
		"_acme-challenge.a.com":              false,
		"a b.example.com":                    false,
		"a\n.example.com":                    false,
		"bücher.example":                     false,
		"192.0.2.7":                          false,
		"*.0.2.7":                            false,
		"2001:db8::1":                        false,
		"example.com/path":                   false,
		"example.com:443":                    false,
		strings.Repeat("a", 64) + ".com":     false,
		strings.Repeat("a", 63) + ".com":     true,
		strings.Repeat("abcd.", 50) + "com":  true, // as long as a name can be
		strings.Repeat("abcd.", 50) + "comm": false,
	} {
		if Certificate(name) != want {
			t.Errorf("Certificate(%q) = %v", name, !want)
		}
	}
}

func TestCertificatesAreSortedDistinctAndFew(t *testing.T) {
	many := make([]string, MaxNames+1)
	for i := range many {
		many[i] = fmt.Sprintf("n%02d.example.com", i)
	}
	for what, c := range map[string]struct {
		names []string
		want  bool
	}{
		"one":                         {[]string{"example.com"}, true},
		"two, sorted":                 {[]string{"*.example.com", "example.com"}, true},
		"as many":                     {many[:MaxNames], true},
		"none":                        {nil, false},
		"not sorted":                  {[]string{"b.example.com", "a.example.com"}, false},
		"one twice":                   {[]string{"a.example.com", "a.example.com"}, false},
		"one too many":                {many, false},
		"one is wrong":                {[]string{"a.example.com", "b"}, false},
		"spoken for":                  {[]string{"*.example.com", "www.example.com"}, false},
		"below that":                  {[]string{"*.example.com", "a.www.example.com"}, true},
		"a wildcard under a wildcard": {[]string{"*.a.example.com", "*.example.com"}, true},
	} {
		if Certificates(c.names) != c.want {
			t.Errorf("%s: %v", what, !c.want)
		}
	}
	if got := Sorted([]string{"b.a", "a.a", "b.a"}); !slices.Equal(got, []string{"a.a", "b.a"}) {
		t.Errorf("Sorted gave %q", got)
	}
	all := []string{"www.example.com", "*.example.com", "example.com", "a.www.example.com", "*.a.example.com", "www.example.net", "a.example.com", "www.example.com"}
	if got := Needed(all); !slices.Equal(got, []string{"*.a.example.com", "*.example.com", "a.www.example.com", "example.com", "www.example.net"}) {
		t.Errorf("Needed gave %q", got)
	}
}

func TestRecordTakesUnderscoresAndNothingElseMore(t *testing.T) {
	for name, want := range map[string]bool{
		"_acme-challenge.shop.example.com":  true,
		"shop.example.com.proofs.dedyn.io":  true,
		"10.77.0.2":                         true, // a record's name, not a host to reach
		"shop":                              false,
		"*.example.com":                     false,
		"_acme-challenge.shop.example.com.": false,
		"_ACME-challenge.shop.example.com":  false,
		"x/../example.com":                  false,
		"x%2f.example.com":                  false,
		"x?.example.com":                    false,
		"x\x00.example.com":                 false,
		"":                                  false,
	} {
		if Record(name) != want {
			t.Errorf("Record(%q) = %v", name, !want)
		}
	}
}

func TestUnderFindsANameInsideAZoneOnALabelBoundary(t *testing.T) {
	for _, c := range []struct {
		name, zone, sub string
		ok              bool
	}{
		{"_acme-challenge.shop.example.com", "example.com", "_acme-challenge.shop", true},
		{"example.com", "example.com", "", true},
		{"_acme-challenge.badexample.com", "example.com", "", false},
		{"example.com", "shop.example.com", "", false},
		{".example.com", "example.com", "", false},
		{"other.com", "example.com", "", false},
	} {
		if sub, ok := Under(c.name, c.zone); sub != c.sub || ok != c.ok {
			t.Errorf("Under(%q, %q) = %q, %v", c.name, c.zone, sub, ok)
		}
	}
}

func TestAWildcardIsProvenAtTheNameItIsUnder(t *testing.T) {
	for name, want := range map[string]string{
		"shop.example.com": "_acme-challenge.shop.example.com",
		"*.example.com":    "_acme-challenge.example.com",
	} {
		if got := Challenge(name); got != want {
			t.Errorf("Challenge(%q) = %q", name, got)
		}
	}
	for sub, want := range map[string]bool{
		"_acme-challenge": true, "_acme-challenge.shop": true,
		"": false, "shop": false, "_acme-challengex.shop": false, "shop._acme-challenge": false,
	} {
		if IsChallenge(sub) != want {
			t.Errorf("IsChallenge(%q) = %v", sub, !want)
		}
	}
}

func TestProofIsAHashAndNothingElse(t *testing.T) {
	const good = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
	for value, want := range map[string]bool{
		good: true, good[:42]: false, good + "A": false, "": false,
		good[:42] + `"`: false, good[:42] + "=": false, good[:42] + " ": false,
		"v=spf1 include:_spf.example.com -all......": false,
	} {
		if Proof(value) != want {
			t.Errorf("Proof(%q) = %v", value, !want)
		}
	}
}

func TestOnlyNamesForProofsTakeThem(t *testing.T) {
	for what, c := range map[string]struct {
		record, zone string
		want         bool
	}{
		"a name for proofs":             {"_acme-challenge.shop.example.org", "example.org", true},
		"the zone's own":                {"_acme-challenge.example.org", "example.org", true},
		"the zone itself":               {"example.org", "example.org", false},
		"any other name":                {"www.example.org", "example.org", false},
		"the word further in":           {"shop._acme-challenge.example.org", "example.org", false},
		"a zone for proofs":             {"_acme-challenge.example.org", "_acme-challenge.example.org", true},
		"any name in it":                {"shop._acme-challenge.example.org", "_acme-challenge.example.org", true},
		"in another zone":               {"_acme-challenge.example.org", "example.net", false},
		"no name":                       {"_acme-challenge.a b.example.org", "example.org", false},
		"a zone that only ends so":      {"_acme-challenge.notexample.org", "example.org", false},
		"a zone whose name begins like": {"www._acme-challenges.example.org", "_acme-challenges.example.org", false},
	} {
		if ForProofs(c.record, c.zone) != c.want {
			t.Errorf("%s: %v", what, !c.want)
		}
	}
}
