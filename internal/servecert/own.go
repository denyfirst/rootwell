package servecert

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/certverify"
)

// What keeps a certificate of the operator's from being shown to browsers.
var (
	// ErrOwnName says a name is not one Rootwell can answer to.
	ErrOwnName = errors.New("not a DNS name of the operator's")
	// ErrOwnNotCovered says the certificate is not for that name.
	ErrOwnNotCovered = errors.New("the certificate does not cover the name")
	// ErrOwnNotUsable says no browser would take the certificate from a website.
	ErrOwnNotUsable = errors.New("the certificate cannot serve a website")
	// ErrOwnDates says the certificate has ended or has not begun.
	ErrOwnDates = errors.New("the certificate is not valid now")
)

// OwnName checks the name people open Rootwell at with a certificate of the
// operator's: a DNS name of at least two labels. localhost and addresses keep
// Rootwell's own certificate, so a wrong choice shuts nobody out (ADR 0128).
func OwnName(value string) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(value, "."))
	if isAddress(name) || !validDNSName(name) || !strings.Contains(name, ".") || strings.HasSuffix(name, ".localhost") {
		return "", ErrOwnName
	}
	// Browsers read a name that ends in a number as an address.
	if last := name[strings.LastIndexByte(name, '.')+1:]; strings.Trim(last, "0123456789") == "" {
		return "", ErrOwnName
	}
	return name, nil
}

// OwnUsable says whether browsers take this certificate from a website at all,
// whatever its name and dates.
func OwnUsable(c *x509.Certificate) error {
	if c == nil || c.IsCA || certverify.CheckCertificatePolicy(c) != nil {
		return ErrOwnNotUsable
	}
	// Browsers take neither Ed25519 nor P-521 from a website.
	switch key := c.PublicKey.(type) {
	case *rsa.PublicKey:
	case *ecdsa.PublicKey:
		if key.Curve.Params().BitSize > 384 {
			return ErrOwnNotUsable
		}
	default:
		return ErrOwnNotUsable
	}
	if c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return ErrOwnNotUsable
	}
	if len(c.ExtKeyUsage)+len(c.UnknownExtKeyUsage) > 0 && !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return ErrOwnNotUsable
	}
	return nil
}

// CheckOwn says why a certificate cannot be shown at name now, or nil.
func CheckOwn(c *x509.Certificate, name string, now time.Time) error {
	if err := OwnUsable(c); err != nil {
		return err
	}
	if c.VerifyHostname(name) != nil {
		return ErrOwnNotCovered
	}
	if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
		return ErrOwnDates
	}
	return nil
}

// OwnNames lists the names in a certificate that Rootwell could be opened at.
// A wildcard is listed as it is: the person writes a name below it.
func OwnNames(c *x509.Certificate) []string {
	var out []string
	for _, value := range c.DNSNames {
		below, wildcard := strings.CutPrefix(value, "*.")
		name, err := OwnName(below)
		if err != nil {
			continue
		}
		if wildcard {
			name = "*." + name
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}
