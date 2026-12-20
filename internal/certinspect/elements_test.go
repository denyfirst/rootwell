package certinspect

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math"
	"math/big"
	"runtime"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/limits"
)

var (
	oidNames = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidOther = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
)

// withExtensions is a certificate or a request that carries the extensions
// as given, whatever they hold.
func withExtensions(t testing.TB, request bool, extensions ...pkix.Extension) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var der []byte
	if request {
		der, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "values.example"}, ExtraExtensions: extensions}, key)
	} else {
		now := time.Now()
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "values.example"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtraExtensions: extensions}
		der, err = x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	}
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// wrap is one DER element of the tag around the content.
func wrap(t testing.TB, class, tag int, content []byte) []byte {
	t.Helper()
	der, err := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: tag == asn1.TagSequence && class == asn1.ClassUniversal, Bytes: content})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func sequence(t testing.TB, content []byte) []byte {
	return wrap(t, asn1.ClassUniversal, asn1.TagSequence, content)
}

// names is the value of a subject alternative name extension with n DNS
// names of size bytes each.
func names(t testing.TB, n, size int) pkix.Extension {
	t.Helper()
	name := wrap(t, asn1.ClassContextSpecific, 2, bytes.Repeat([]byte("a"), size))
	return pkix.Extension{Id: oidNames, Value: sequence(t, bytes.Repeat(name, n))}
}

// A certificate of 12 MB holding six million empty names took 4 s and
// 588 MiB to read. What it is made of is counted first.
func TestWhatACertificateIsMadeOfIsCountedBeforeItIsRead(t *testing.T) {
	const million = 1_000_000
	for name, extension := range map[string]pkix.Extension{
		"empty names":    names(t, million, 0),
		"key uses":       {Id: oidUsage, Value: sequence(t, bytes.Repeat(wrap(t, asn1.ClassUniversal, asn1.TagOID, []byte{42}), million))},
		"names, trailer": {Id: oidNames, Value: append(names(t, 1, 1).Value, names(t, million, 0).Value...)},
		"in a sequence":  {Id: oidNames, Value: sequence(t, names(t, million, 0).Value)},
		"another kind":   {Id: oidOther, Value: names(t, million, 0).Value},
	} {
		for kind, request := range map[string]bool{"certificate": false, "request": true} {
			der := withExtensions(t, request, extension)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			var err error
			if request {
				var read *x509.CertificateRequest
				if read, err = ParseRequestDER(der); read != nil {
					t.Errorf("%s, %s: a request was returned", name, kind)
				}
			} else {
				var read *x509.Certificate
				if read, err = ParseDER(der); read != nil {
					t.Errorf("%s, %s: a certificate was returned", name, kind)
				}
			}
			runtime.ReadMemStats(&after)
			if !errors.Is(err, ErrResourceLimit) {
				t.Errorf("%s, %s: %v", name, kind, err)
			}
			// Reading one allocates sixteen bytes for each value, at the
			// least; counting stops at the limit, so it allocates the same
			// for any input.
			if spent := after.TotalAlloc - before.TotalAlloc; spent > 2<<20 {
				t.Errorf("%s, %s: %d bytes allocated for an input of %d", name, kind, spent, len(der))
			}
			if request {
				continue
			}
			for form, input := range map[string][]byte{"DER": der, "PEM": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})} {
				if _, err := Inspect(input); !errors.Is(err, ErrResourceLimit) {
					t.Errorf("%s, %s: Inspect = %v", name, form, err)
				}
			}
		}
	}
}

// The limit that was there for what Inspect shows is now the limit for every
// reader, and nothing under it is refused.
func TestACertificateListsAsManyValuesAsTheLimit(t *testing.T) {
	// One more entry is the extension itself.
	fits, over := withExtensions(t, false, names(t, limits.MaxMetadataValues-1, 12)), withExtensions(t, false, names(t, limits.MaxMetadataValues, 12))
	certificate, err := ParseDER(fits)
	if err != nil || len(certificate.DNSNames) != limits.MaxMetadataValues-1 {
		t.Fatalf("the most names there can be were refused: %v", err)
	}
	if result, err := Inspect(fits); err != nil || len(result.DNSNames) != limits.MaxMetadataValues-1 {
		t.Fatalf("Inspect refused the most names there can be: %v", err)
	}
	if certificate, err := ParseDER(over); certificate != nil || !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("one name more: %v", err)
	}
	// Real certificates list names, uses, policies and more; a thousand of
	// each is far from the limit on elements.
	mixed := withExtensions(t, false, names(t, 1000, 20), pkix.Extension{Id: oidOther, Value: names(t, 1000, 3).Value}, pkix.Extension{Id: append(oidOther, 2), Value: []byte("not DER at all")})
	if _, err := ParseDER(mixed); err != nil {
		t.Fatalf("a large honest certificate: %v", err)
	}
}

func TestElementsAreCountedToTheLastOne(t *testing.T) {
	empty := wrap(t, asn1.ClassContextSpecific, 2, nil)
	for _, c := range []struct {
		name string
		der  []byte
		fits bool
	}{
		{"nothing", nil, true},
		{"not DER", []byte("not DER"), true},
		{"exactly the limit", sequence(t, bytes.Repeat(empty, maxElements-1)), true},
		{"one more", sequence(t, bytes.Repeat(empty, maxElements)), false},
		{"one more, then damage", sequence(t, append(bytes.Repeat(empty, maxElements), 0xff)), false},
		{"deep", func() []byte {
			der := bytes.Repeat(empty, maxElements)
			for range 50 {
				der = sequence(t, der)
			}
			return der
		}(), false},
		{"in an octet string", sequence(t, wrap(t, asn1.ClassUniversal, asn1.TagOctetString, sequence(t, bytes.Repeat(empty, maxElements)))), false},
		// Text in an octet string is not taken apart.
		{"text in an octet string", sequence(t, wrap(t, asn1.ClassUniversal, asn1.TagOctetString, bytes.Repeat([]byte{4, 0}, maxElements))), true},
	} {
		if got := elementsFit(c.der); got != c.fits {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	// Nesting costs elements, so it ends at the limit and not with the stack.
	der := []byte{}
	for range 3000 {
		der = sequence(t, der)
	}
	if !elementsFit(der) {
		t.Error("3,000 levels were refused")
	}
}

// Whatever crypto/x509 lists was counted, so nothing it would build a list
// for can pass uncounted. Each value is at least one element.
func FuzzEveryListedValueWasCounted(f *testing.F) {
	f.Add(withExtensions(f, false, names(f, 5, 3)))
	f.Add(withExtensions(f, false, names(f, 40, 0), pkix.Extension{Id: oidUsage, Value: sequence(f, bytes.Repeat(wrap(f, asn1.ClassUniversal, asn1.TagOID, []byte{42}), 9))}))
	f.Add(withExtensions(f, false, pkix.Extension{Id: oidNames, Value: append(names(f, 3, 1).Value, 0, 0)}))
	f.Add(withExtensions(f, true, names(f, 7, 2)))
	count := func(der []byte) int {
		left := math.MaxInt
		countElements(der, &left)
		return math.MaxInt - left
	}
	f.Fuzz(func(t *testing.T, der []byte) {
		if c, err := x509.ParseCertificate(der); err == nil {
			listed := valueCount(c) + len(c.Subject.Names) + len(c.Issuer.Names) + len(c.Policies) + len(c.OCSPServer) + len(c.IssuingCertificateURL) +
				len(c.CRLDistributionPoints) + len(c.PermittedDNSDomains) + len(c.ExcludedDNSDomains) + len(c.PermittedEmailAddresses) + len(c.ExcludedEmailAddresses) +
				len(c.PermittedURIDomains) + len(c.ExcludedURIDomains) + len(c.PermittedIPRanges) + len(c.ExcludedIPRanges)
			if counted := count(der); listed > counted {
				t.Fatalf("%d values listed, %d elements counted", listed, counted)
			}
		}
		if r, err := x509.ParseCertificateRequest(der); err == nil {
			listed := len(r.DNSNames) + len(r.EmailAddresses) + len(r.IPAddresses) + len(r.URIs) + len(r.Extensions) + len(r.Subject.Names)
			if counted := count(der); listed > counted {
				t.Fatalf("%d values listed, %d elements counted", listed, counted)
			}
		}
	})
}
