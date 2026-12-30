package certinspect

import (
	"crypto/x509"
	"encoding/asn1"
)

// CountNames returns how many names c speaks for, of every kind. Go passes over the
// kinds it does not know, so whoever must know that there is no other name has to
// count them. It is -1 when the names cannot be read, and 0 when there are none.
func CountNames(c *x509.Certificate) int {
	for _, e := range c.Extensions {
		if !e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var all []asn1.RawValue
		if rest, err := asn1.Unmarshal(e.Value, &all); err != nil || len(rest) != 0 {
			return -1
		}
		return len(all)
	}
	return 0
}
