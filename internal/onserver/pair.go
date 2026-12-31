package onserver

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/certinspect"
	"github.com/denyfirst/rootwell/internal/keymatch"
	"github.com/denyfirst/rootwell/internal/signaturecost"
)

// Why files that are there cannot be a place.
var (
	errNoPair    = errors.New("they do not hold a certificate and its own key")
	errLocked    = errors.New("the key is locked with a password, and the program would need it for a new one too")
	errMore      = errors.New("they hold something else than certificates and one key, which would be lost")
	errAuthority = errors.New("the certificate is one of an authority, not of a website")
)

// pair is a certificate and its key, as they go into files.
type pair struct {
	leaf        *x509.Certificate
	with        []string // the fingerprints of those that lead to its root
	certificate []byte   // PEM: the certificate, then those
	key         []byte   // PEM, PKCS #8
}

func (p pair) clear() { clear(p.key) }

// fingerprint names a certificate as Rootwell does.
func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	pairs := make([]string, len(sum))
	for i := range sum {
		pairs[i] = strings.ToUpper(hex.EncodeToString(sum[i : i+1]))
	}
	return strings.Join(pairs, ":")
}

// newPair checks a certificate and a key somebody sent, and writes both anew.
func newPair(chain [][]byte, key []byte) (pair, error) {
	var out pair
	var work signaturecost.Budget
	var last *x509.Certificate
	for i, der := range chain {
		c, err := certinspect.ParseDER(der)
		if err != nil || i > 0 && (!c.IsCA || !work.Spend(last, c) || last.CheckSignatureFrom(c) != nil) {
			return pair{}, errNoPair
		}
		if i == 0 {
			if c.IsCA {
				return pair{}, errAuthority
			}
			out.leaf = c
		} else if !selfIssued(c) {
			out.with = append(out.with, fingerprint(c.Raw))
		}
		out.certificate = append(out.certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		last = c
	}
	if out.leaf == nil {
		return pair{}, errNoPair
	}
	if err := keymatch.WithMatchedKey(out.leaf.Raw, key, func(_ *x509.Certificate, k any) error {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		defer clear(der)
		if err != nil {
			return err
		}
		out.key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		return nil
	}); err != nil {
		return pair{}, errNoPair
	}
	return out, nil
}

// selfIssued reports whether c is a root by its names. Not every program sends one.
func selfIssued(c *x509.Certificate) bool { return bytes.Equal(c.RawIssuer, c.RawSubject) }

// readPair reads a certificate and its key from the files that are there. files are
// the certificate's and the key's, or one that holds both.
func readPair(files ...[]byte) (leafOf, error) {
	var leaf *x509.Certificate
	var with []string
	var key []byte
	defer func() { clear(key) }()
	for i, data := range files {
		for {
			block, rest := pem.Decode(data)
			if block == nil {
				if bytes.Contains(rest, []byte("-----BEGIN ")) {
					return leafOf{}, errNoPair
				}
				break
			}
			data = rest
			switch block.Type {
			case "CERTIFICATE":
				if i == 1 { // the key's own file
					return leafOf{}, errMore
				}
				c, err := certinspect.ParseDER(block.Bytes)
				if leaf != nil {
					if err == nil && !selfIssued(c) {
						with = append(with, fingerprint(c.Raw))
					}
					continue
				}
				if err != nil {
					return leafOf{}, errNoPair
				}
				if c.IsCA && !selfIssued(c) {
					return leafOf{}, errAuthority
				}
				leaf = c
			case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY":
				if key != nil || i == 0 && len(files) == 2 {
					clear(block.Bytes)
					return leafOf{}, errMore
				}
				key = pem.EncodeToMemory(block)
				clear(block.Bytes)
			case "EC PARAMETERS": // OpenSSL writes the curve of a key before it
			default:
				return leafOf{}, errMore
			}
		}
	}
	if leaf == nil || key == nil {
		return leafOf{}, errNoPair
	}
	switch err := keymatch.WithMatchedKey(leaf.Raw, key, func(*x509.Certificate, any) error { return nil }); {
	case errors.Is(err, keymatch.ErrEncryptedPrivateKey):
		return leafOf{}, errLocked
	case err != nil:
		return leafOf{}, errNoPair
	}
	return leafOf{Leaf: leaf, Fingerprint: fingerprint(leaf.Raw), With: with}, nil
}

// forServers reports whether c may be shown by a server.
func forServers(c *x509.Certificate) bool {
	if len(c.ExtKeyUsage) == 0 && len(c.UnknownExtKeyUsage) == 0 {
		return true
	}
	return slices.ContainsFunc(c.ExtKeyUsage, func(u x509.ExtKeyUsage) bool { return u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny })
}

// valid reports whether c is valid at the time now.
func validAt(c *x509.Certificate, now time.Time) bool {
	return !now.Before(c.NotBefore) && now.Before(c.NotAfter)
}

// leafOf is a certificate that is in place.
type leafOf struct {
	Leaf        *x509.Certificate
	Fingerprint string
	With        []string // the fingerprints of those that lead to its root, as its file has them
}
