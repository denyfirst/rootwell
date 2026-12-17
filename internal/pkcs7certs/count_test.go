package pkcs7certs

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/denyfirst/rootwell/internal/limits"
)

// A bundle that holds millions of empty elements where a few belong is
// refused once it holds one too many, before the rest are read: reading them
// all first took gigabytes in the browser.
func TestABundleOfManyElementsIsRefusedBeforeTheyAreRead(t *testing.T) {
	empties := bytes.Repeat([]byte{0x30, 0x00}, 1<<18)
	cases := map[string][]byte{
		"content info":              raw(t, asn1.ClassUniversal, asn1.TagSequence, marshal(t, oidSignedData), empties),
		"wrapped signed data":       raw(t, asn1.ClassUniversal, asn1.TagSequence, marshal(t, oidSignedData), raw(t, asn1.ClassContextSpecific, 0, empties)),
		"content":                   p7b{content: empties}.build(t),
		"certificates":              p7b{certs: [][]byte{empties}}.build(t),
		"one too many certificates": p7b{certs: [][]byte{bytes.Repeat(certificates(t, 1)[0], limits.MaxCertificatesPerBundle+1)}}.build(t),
	}
	for name, input := range cases {
		if !IsPKCS7(input) {
			t.Fatalf("%s: not taken for PKCS#7", name)
		}
		var err error
		allocations := testing.AllocsPerRun(1, func() { _, err = Parse(input) })
		if !errors.Is(err, ErrUnsupported) {
			t.Fatalf("%s: Parse = %v; want ErrUnsupported", name, err)
		}
		if allocations > 1000 {
			t.Fatalf("%s: %.0f allocations: the elements were read before they were counted", name, allocations)
		}
	}
	// The signed data's own fields are counted the same way.
	fields := raw(t, asn1.ClassUniversal, asn1.TagSequence, marshal(t, oidSignedData),
		raw(t, asn1.ClassContextSpecific, 0, raw(t, asn1.ClassUniversal, asn1.TagSequence, marshal(t, 1), empties)))
	var err error
	if allocations := testing.AllocsPerRun(1, func() { _, err = Parse(fields) }); !errors.Is(err, ErrUnsupported) || allocations > 1000 {
		t.Fatalf("signed data fields: %v after %.0f allocations", err, allocations)
	}
	// Exactly as many certificates as Rootwell reads is still a bundle.
	if out, err := Parse(p7b{certs: certificates(t, limits.MaxCertificatesPerBundle)}.build(t)); err != nil || len(out) != limits.MaxCertificatesPerBundle {
		t.Fatalf("%d certificates: %d read, %v", limits.MaxCertificatesPerBundle, len(out), err)
	}
}
