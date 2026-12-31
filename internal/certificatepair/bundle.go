package certificatepair

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/denyfirst/rootwell/internal/browserprivateconvert"
	"github.com/denyfirst/rootwell/internal/certinspect"
	"github.com/denyfirst/rootwell/internal/keymatch"
	"github.com/denyfirst/rootwell/internal/publicinventory"
	"github.com/denyfirst/rootwell/internal/signaturecost"
)

const MaxBundleBytes = 768 << 10
const MaxBundleCertificates = 16
const MaxBundleDERBytes = 512 << 10

// SelectionRequired contains public candidates only: each one that saving
// would accept. A preview grants no authority to save.
type SelectionRequired struct{ Candidates []publicinventory.Record }

func (*SelectionRequired) Error() string { return "choose the primary certificate" }

// Analyze compares a bounded public collection with a strict optional key.
// It returns no private bytes. Mismatch is a successful comparison, not a
// parsing/password error and not a certificate-trust verdict.
func Analyze(input, key, password []byte) ([]publicinventory.Record, error) {
	records, canonical, err := analyze(input, key, password, "", "")
	clear(canonical)
	return records, err
}

func analyze(input, key, password []byte, owner, location string) ([]publicinventory.Record, []byte, error) {
	if len(input) == 0 || len(input) > MaxBundleBytes || len(key) > 64<<10 || len(password) > 256 || (len(key) == 0 && len(password) != 0) {
		return nil, nil, ErrInvalid
	}
	var catalog publicinventory.Catalog
	records, err := catalog.Add(input, owner, location)
	if err != nil || len(records) == 0 || len(records) > MaxBundleCertificates {
		return nil, nil, ErrInvalid
	}
	totalDER := 0
	for i := range records {
		totalDER += len(records[i].DER)
		records[i].KeyStatus = "not-added"
	}
	if totalDER > MaxBundleDERBytes {
		return nil, nil, ErrInvalid
	}
	if len(key) == 0 {
		return records, nil, nil
	}
	var canonical []byte
	err = browserprivateconvert.WithInputKey(key, password, func(k any, _ keymatch.Encoding) error {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		defer clear(der)
		if err != nil || len(der) == 0 || len(der) > 64<<10 {
			return ErrInvalid
		}
		for i := range records {
			result, err := keymatch.Match(records[i].DER, der)
			if err != nil {
				return ErrInvalid
			}
			records[i].HasPrivateKey = true
			records[i].KeyStatus = "mismatch"
			if result.Match {
				records[i].KeyStatus = "matched"
			}
		}
		canonical = bytes.Clone(der)
		return nil
	})
	if err != nil {
		clear(canonical)
		if browserprivateconvert.InputRefusal(err) {
			return nil, nil, err
		}
		return nil, nil, ErrInvalid
	}
	return records, canonical, nil
}

// ErrSeparate refuses files that hold separate certificates: no choice among
// them could be saved, since one saved certificate keeps only its own chain
// and its same-key renewals. It is ErrInvalid to any caller that does not
// ask for it.
var ErrSeparate = fmt.Errorf("%w: the files hold separate certificates", ErrInvalid)

// ErrAuthorityKey refuses a private key offered with a certificate authority:
// Rootwell keeps the keys of the certificates websites use, never a key that
// can sign certificates for any name. The authority's certificate alone is
// accepted. It is ErrInvalid to any caller that does not ask for it.
var ErrAuthorityKey = fmt.Errorf("%w: a private key is never kept with a certificate authority", ErrInvalid)

// ErrTooMuch refuses files whose certificates ask for more signature checking
// than signaturecost.Limit. It is ErrInvalid to any caller that does not ask
// for it.
var ErrTooMuch = fmt.Errorf("%w: %w", ErrInvalid, signaturecost.ErrTooMuch)

// PrepareBundle selects one primary record while preserving all supplied public
// certificates. Issuer signatures are checked, but no included root is trusted.
// Unrelated, ambiguous, cyclic or name-only issuer collections are refused.
// A valid unrelated key may be retained only with explicit acknowledgement by
// the writer; callers receive its computed status, never a client-supplied one.
// Without a selection, it offers only the choices saving would accept, and
// answers ErrSeparate when there is none.
func PrepareBundle(input, key, password []byte, owner, location, selected string) (publicinventory.Record, []byte, error) {
	records, canonical, err := analyze(input, key, password, owner, location)
	if err != nil {
		return publicinventory.Record{}, nil, err
	}
	ok := false
	defer func() {
		if !ok {
			clear(canonical)
		}
	}()
	certs := make([]*x509.Certificate, len(records))
	var candidates, matching []publicinventory.Record
	for i, r := range records {
		certs[i], err = certinspect.ParseDER(r.DER)
		if err != nil {
			return publicinventory.Record{}, nil, ErrInvalid
		}
		if len(key) != 0 && certs[i].IsCA && r.KeyStatus == "matched" {
			return publicinventory.Record{}, nil, ErrAuthorityKey
		}
		if !certs[i].IsCA {
			candidates = append(candidates, r)
			if r.KeyStatus == "matched" {
				matching = append(matching, r)
			}
		}
	}
	if len(candidates) == 0 {
		candidates = records
	}
	signed := newSignatures(certs)
	if selected == "" {
		choices := candidates
		if len(matching) != 0 {
			choices = matching
		}
		if len(choices) != 1 {
			// Asking for a choice that saving then refuses helps no one.
			var savable []publicinventory.Record
			refusal := ErrSeparate
			for _, choice := range choices {
				i := indexOf(records, choice.Fingerprint)
				if i < 0 {
					continue
				}
				if len(key) != 0 && certs[i].IsCA {
					// Only authorities are offered when the files hold
					// nothing else, so this names every choice.
					refusal = ErrAuthorityKey
					continue
				}
				_, err := assemble(records, signed, i)
				if signed.work.Over() {
					return publicinventory.Record{}, nil, ErrTooMuch
				}
				if err == nil {
					savable = append(savable, choice)
				} else if !errors.Is(err, ErrSeparate) {
					refusal = ErrInvalid
				}
			}
			if len(savable) == 0 {
				return publicinventory.Record{}, nil, refusal
			}
			return publicinventory.Record{}, nil, &SelectionRequired{Candidates: savable}
		}
		selected = choices[0].Fingerprint
	}
	index := indexOf(records, selected)
	if index < 0 {
		return publicinventory.Record{}, nil, ErrInvalid
	}
	if len(key) != 0 && certs[index].IsCA {
		return publicinventory.Record{}, nil, ErrAuthorityKey
	}
	r, err := assemble(records, signed, index)
	if signed.work.Over() {
		return publicinventory.Record{}, nil, ErrTooMuch
	}
	if err != nil {
		return publicinventory.Record{}, nil, err
	}
	ok = true
	return r, canonical, nil
}

// signatures checks whether one certificate of a file signed another, each
// pair once: offering every choice assembles the same pairs again. Together
// the checks may cost at most signaturecost.Limit; past it no signature is
// checked, and whoever assembled must refuse the file.
type signatures struct {
	certs   []*x509.Certificate
	answers map[[2]int]bool
	checks  int
	work    signaturecost.Budget
}

func newSignatures(certs []*x509.Certificate) *signatures {
	return &signatures{certs: certs, answers: map[[2]int]bool{}}
}

// by reports whether certs[child] carries a valid signature by certs[parent].
func (s *signatures) by(child, parent int) bool {
	pair := [2]int{child, parent}
	if answer, done := s.answers[pair]; done {
		return answer
	}
	if !s.work.Spend(s.certs[child], s.certs[parent]) {
		return false
	}
	s.checks++
	answer := s.certs[child].CheckSignatureFrom(s.certs[parent]) == nil
	s.answers[pair] = answer
	return answer
}

// indexOf finds the last record with this fingerprint, or -1.
func indexOf(records []publicinventory.Record, fingerprint string) int {
	index := -1
	for i, r := range records {
		if r.Fingerprint == fingerprint {
			index = i
		}
	}
	return index
}

// assemble builds the record for records[index]: its issuers found in the
// collection by name and signature, then the whole collection, which may
// hold besides only same-key, same-issuer certificates (renewals). Anything
// else is refused.
func assemble(records []publicinventory.Record, signed *signatures, index int) (publicinventory.Record, error) {
	certs := signed.certs
	r := records[index]
	seen := map[int]bool{index: true}
	current := index
	for {
		child := certs[current]
		if bytes.Equal(child.RawIssuer, child.RawSubject) && signed.by(current, current) {
			break
		}
		parent := -1
		for i, candidate := range certs {
			if i == current || !bytes.Equal(child.RawIssuer, candidate.RawSubject) || !signed.by(current, i) {
				continue
			}
			if parent != -1 {
				return publicinventory.Record{}, ErrInvalid
			}
			parent = i
		}
		if parent == -1 {
			break
		} // partial chain; no trust claim
		if seen[parent] {
			return publicinventory.Record{}, ErrInvalid
		}
		seen[parent] = true
		r.IssuerDER = append(r.IssuerDER, bytes.Clone(records[parent].DER))
		current = parent
	}
	for i, cert := range certs {
		if !seen[i] {
			// A CA named as an issuer of the chain that did not sign it: a
			// name-only issuer, never merely a separate certificate.
			for j := range certs {
				if cert.IsCA && seen[j] && bytes.Equal(certs[j].RawIssuer, cert.RawSubject) {
					return publicinventory.Record{}, ErrInvalid
				}
			}
			for j, issuer := range certs {
				if i != j && issuer.IsCA && bytes.Equal(cert.RawIssuer, issuer.RawSubject) && !signed.by(i, j) {
					return publicinventory.Record{}, ErrInvalid
				}
			}
			if cert.IsCA || !bytes.Equal(cert.RawSubjectPublicKeyInfo, certs[index].RawSubjectPublicKeyInfo) || !bytes.Equal(cert.RawIssuer, certs[index].RawIssuer) {
				return publicinventory.Record{}, ErrSeparate
			}
		}
		r.BundleDER = append(r.BundleDER, bytes.Clone(records[i].DER))
	}
	return r, nil
}

// PublicPEM reconstructs only public CERTIFICATE blocks; passwords, file names
// and unknown input bytes are never retained as attachments.
func PublicPEM(certificates [][]byte) []byte {
	var out []byte
	for _, der := range certificates {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return out
}

// Intermediates are the issuers between a certificate and its root, as a website sends
// them. A self-signed root is left out: whoever checks the certificate has it already.
func Intermediates(issuers [][]byte) [][]byte {
	var certs []*x509.Certificate
	for _, der := range issuers {
		if c, err := certinspect.ParseDER(der); err == nil {
			certs = append(certs, c)
		}
	}
	var out [][]byte
	signed := newSignatures(certs)
	for i, c := range certs {
		if !bytes.Equal(c.RawIssuer, c.RawSubject) || !signed.by(i, i) {
			out = append(out, c.Raw)
		}
	}
	return out
}
