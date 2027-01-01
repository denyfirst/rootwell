package letsencrypt

import (
	"bytes"
	"crypto/x509"
	"slices"
	"time"

	"github.com/denyfirst/rootwell/internal/certinspect"
	"github.com/denyfirst/rootwell/internal/certverify"
)

// maxChain is how many certificates are taken: the certificate and those between
// it and its root.
const maxChain = 5

// certificate refuses every chain but the one that was asked for: its first
// certificate has the key that was made for it and exactly the names asked for, is
// for a server and valid at now, each is signed by the next, and they lead to one
// of roots. One that is all of this but begins later is ErrClock.
func certificate(chain [][]byte, key []byte, names []string, roots *x509.CertPool, now time.Time) error {
	bad := fail(ErrCertificate)
	if len(chain) == 0 || len(chain) > maxChain || roots == nil {
		return bad
	}
	at := now // or when the last of them begins
	between := x509.NewCertPool()
	var leaf, before *x509.Certificate
	for i, der := range chain {
		// certinspect refuses a key so large that checking a signature by it costs.
		c, err := certinspect.ParseDER(der)
		if err != nil || !bytes.Equal(c.Raw, der) || certverify.CheckCertificatePolicy(c) != nil || !now.Before(c.NotAfter) {
			return bad
		}
		if at.Before(c.NotBefore) {
			at = c.NotBefore
		}
		if i == 0 {
			leaf = c
		} else {
			if before.CheckSignatureFrom(c) != nil {
				return bad
			}
			between.AddCert(c)
		}
		before = c
	}
	if leaf.IsCA || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, key) || !exactly(leaf, names) || !forServers(leaf) {
		return bad
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: between, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, MaxConstraintComparisions: 10000,
	}); err != nil {
		return bad
	}
	if at.After(now) {
		return fail(ErrClock)
	}
	return nil
}

// forServers reports whether c is for proving a server, and for nothing but that
// and proving a client.
func forServers(c *x509.Certificate) bool {
	return c.KeyUsage&x509.KeyUsageDigitalSignature != 0 &&
		c.KeyUsage & ^(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment) == 0 &&
		len(c.UnknownExtKeyUsage) == 0 && slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) &&
		!slices.ContainsFunc(c.ExtKeyUsage, func(u x509.ExtKeyUsage) bool {
			return u != x509.ExtKeyUsageServerAuth && u != x509.ExtKeyUsageClientAuth
		})
}

// exactly reports whether c speaks for names and nothing else.
func exactly(c *x509.Certificate, names []string) bool {
	got := slices.Clone(c.DNSNames)
	slices.Sort(got)
	if !slices.Equal(got, names) || c.Subject.CommonName != "" && !slices.Contains(names, c.Subject.CommonName) {
		return false
	}
	return certinspect.CountNames(c) == len(names) // one more would be a name nobody asked for
}
