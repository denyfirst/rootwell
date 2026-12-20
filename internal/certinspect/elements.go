package certinspect

import (
	"crypto/x509"
	"encoding/asn1"

	"github.com/denyfirst/rootwell/internal/limits"
)

// maxElements is the most DER elements a certificate or request may be made
// of. A name or other value takes one to a few, so this leaves room for the
// limits.MaxMetadataValues a certificate may list.
const maxElements = 4 * limits.MaxMetadataValues

// elementsFit counts what a certificate or request is made of before
// crypto/x509 reads it, which builds a list entry for each of its names: a
// certificate of 12 MB can hold six million empty ones. Counting stops one
// element past the limit.
//
// It counts every element crypto/x509 could read, so it goes into whatever
// holds other elements, and into the value of an extension, which is DER in
// an octet string. Where the content is not DER, counting of that content
// ends, as crypto/x509's reading of it would.
func elementsFit(der []byte) bool {
	left := maxElements
	countElements(der, &left)
	return left >= 0
}

func countElements(content []byte, left *int) {
	for len(content) != 0 && *left >= 0 {
		var element asn1.RawValue
		rest, err := asn1.Unmarshal(content, &element)
		if err != nil {
			return
		}
		*left--
		content = rest
		octets := element.Class == asn1.ClassUniversal && element.Tag == asn1.TagOctetString
		switch {
		case element.IsCompound:
			countElements(element.Bytes, left)
		case octets && len(element.Bytes) != 0 && element.Bytes[0]&0x20 != 0:
			// An octet string that starts with an element holding others.
			// What follows that first element counts too: crypto/x509
			// reads an extension without asking where it ends.
			countElements(element.Bytes, left)
		}
	}
}

// valueCount is how many names, uses and extensions a certificate lists.
func valueCount(c *x509.Certificate) int {
	return len(c.DNSNames) + len(c.EmailAddresses) + len(c.IPAddresses) + len(c.URIs) +
		len(c.ExtKeyUsage) + len(c.UnknownExtKeyUsage) + len(c.Extensions) + len(c.UnhandledCriticalExtensions)
}
