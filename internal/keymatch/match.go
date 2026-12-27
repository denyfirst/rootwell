// Package keymatch determines whether one private key corresponds to one
// X.509 certificate without exposing private-key material.
package keymatch

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"

	"github.com/denyfirst/rootwell/internal/certinspect"
	"github.com/denyfirst/rootwell/internal/limits"
)

var (
	ErrInvalidCertificate          = errors.New("certificate is invalid")
	ErrEmptyPrivateKey             = errors.New("private key input is empty")
	ErrPrivateKeyTooLarge          = errors.New("private key input exceeds size limit")
	ErrUnsupportedPrivateKeyFormat = errors.New("private key encoding is unsupported")
	ErrEncryptedPrivateKey         = errors.New("encrypted private keys are unsupported")
	ErrInvalidPrivateKey           = errors.New("private key is invalid")
	ErrUnsupportedPrivateKey       = errors.New("private key algorithm is unsupported")
	ErrPrivateKeyResourceLimit     = errors.New("private key exceeds resource limit")
	ErrKeyMismatch                 = errors.New("certificate and private key do not match")
)

var rsaEncryptionOID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
var ecPublicKeyOID = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
var ed25519OID = asn1.ObjectIdentifier{1, 3, 101, 112}

// Encoding identifies the exact accepted private-key container.
type Encoding string

const (
	EncodingPKCS8PEM Encoding = "pkcs8-pem"
	EncodingPKCS8DER Encoding = "pkcs8-der"
	EncodingPKCS1PEM Encoding = "pkcs1-pem"
	EncodingPKCS1DER Encoding = "pkcs1-der"
	EncodingSEC1PEM  Encoding = "sec1-pem"
	EncodingSEC1DER  Encoding = "sec1-der"
)

// Result contains only public metadata derived from the certificate and key.
type Result struct {
	Match                   bool
	CertificateEncoding     certinspect.Encoding
	PrivateKeyEncoding      Encoding
	CertificateKeyAlgorithm string
	PrivateKeyAlgorithm     string
	PublicKeyBits           int
	PublicKeyCurve          string
	PublicKeySHA256         string
}

// Match parses exactly one certificate and exactly one unencrypted private
// key, then compares canonical SubjectPublicKeyInfo values in constant time.
// Parsing success is not an algorithm-strength or certificate-trust verdict.
func Match(certificateInput, privateKeyInput []byte) (result Result, err error) {
	certificate, certificateEncoding, parseErr := certinspect.Parse(certificateInput)
	if parseErr != nil {
		return Result{}, ErrInvalidCertificate
	}

	privateKey, privateKeyEncoding, parseErr := parsePrivateKey(privateKeyInput)
	if parseErr != nil {
		return Result{}, parseErr
	}
	defer destroyPrivateKey(privateKey)

	privatePublicKey, ok := publicKey(privateKey)
	if !ok {
		return Result{}, ErrUnsupportedPrivateKey
	}
	certificateSPKI, marshalErr := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if marshalErr != nil {
		return Result{}, ErrInvalidCertificate
	}
	privateSPKI, marshalErr := x509.MarshalPKIXPublicKey(privatePublicKey)
	if marshalErr != nil {
		return Result{}, ErrInvalidPrivateKey
	}
	defer clear(privateSPKI)

	matches := len(certificateSPKI) == len(privateSPKI) && subtle.ConstantTimeCompare(certificateSPKI, privateSPKI) == 1
	if matches && !Works(privateKey) {
		return Result{}, ErrInvalidPrivateKey
	}
	digest := sha256.Sum256(privateSPKI)
	bits, curve := publicKeyDetails(privatePublicKey)
	return Result{
		Match:                   matches,
		CertificateEncoding:     certificateEncoding,
		PrivateKeyEncoding:      privateKeyEncoding,
		CertificateKeyAlgorithm: certificate.PublicKeyAlgorithm.String(),
		PrivateKeyAlgorithm:     privateKeyAlgorithm(privateKey),
		PublicKeyBits:           bits,
		PublicKeyCurve:          curve,
		PublicKeySHA256:         colonHex(digest[:]),
	}, nil
}

// WithMatchedKey lends a strictly parsed matching key to an internal callback.
// The callback must not retain the key. Parsed key memory is cleared on a
// best-effort basis after it returns; Go runtime copies cannot be guaranteed
// erased. No trust or suitability policy is inferred from a match.
func WithMatchedKey(certificateInput, privateKeyInput []byte, use func(*x509.Certificate, any) error) error {
	if use == nil {
		return ErrInvalidPrivateKey
	}
	certificate, key, err := matchedKey(certificateInput, privateKeyInput)
	if err != nil {
		return err
	}
	defer destroyPrivateKey(key)
	return use(certificate, key)
}

// MatchedKey is WithMatchedKey for the server itself, which signs with the key
// for as long as it runs: the key is the caller's, and is not cleared.
func MatchedKey(certificateInput, privateKeyInput []byte) (*x509.Certificate, crypto.Signer, error) {
	certificate, key, err := matchedKey(certificateInput, privateKeyInput)
	if err != nil {
		return nil, nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		destroyPrivateKey(key)
		return nil, nil, ErrUnsupportedPrivateKey
	}
	return certificate, signer, nil
}

func matchedKey(certificateInput, privateKeyInput []byte) (_ *x509.Certificate, key any, err error) {
	certificate, _, err := certinspect.Parse(certificateInput)
	if err != nil {
		return nil, nil, ErrInvalidCertificate
	}
	if key, _, err = parsePrivateKey(privateKeyInput); err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			destroyPrivateKey(key)
		}
	}()
	public, ok := publicKey(key)
	if !ok {
		return nil, key, ErrUnsupportedPrivateKey
	}
	certificateSPKI, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil {
		return nil, key, ErrInvalidCertificate
	}
	keySPKI, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return nil, key, ErrInvalidPrivateKey
	}
	defer clear(keySPKI)
	if len(certificateSPKI) != len(keySPKI) || subtle.ConstantTimeCompare(certificateSPKI, keySPKI) != 1 {
		return nil, key, ErrKeyMismatch
	}
	if !Works(key) {
		return nil, key, ErrInvalidPrivateKey
	}
	return certificate, key, nil
}

// Works reports whether a parsed private key does what its public key says.
// Reading a key shows that, except for an RSA key of more than two primes: Go
// then compares neither the primes nor the private exponent with the modulus,
// so anyone could write a key for the public key of a certificate that signs
// nothing. Such a key signs once here, and is checked.
func Works(key any) bool {
	value, ok := key.(*rsa.PrivateKey)
	if !ok || len(value.Primes) == 2 {
		return true
	}
	product := big.NewInt(1)
	for _, prime := range value.Primes {
		next := new(big.Int).Mul(product, prime)
		wipe(product)
		product = next
	}
	if product.Cmp(value.N) != 0 {
		return false
	}
	digest := sha256.Sum256([]byte("Rootwell checks that this key signs"))
	signature, err := rsa.SignPKCS1v15(nil, value, crypto.SHA256, digest[:])
	return err == nil && rsa.VerifyPKCS1v15(&value.PublicKey, crypto.SHA256, digest[:], signature) == nil
}

// ClearParsedKey best-effort clears Go's exported private-key structures.
// Runtime copies, ECDSA scalar internals, swap, and crash dumps remain outside
// this guarantee. It is for keys returned by a separately reviewed decoder.
func ClearParsedKey(key any) { destroyPrivateKey(key) }

// WithPrivateKey lends one strictly parsed, unencrypted private key to an
// internal caller. The callback must not retain it or return key material in
// diagnostics. Parsed values are cleared on a best-effort basis afterward.
func WithPrivateKey(input []byte, use func(any, Encoding) error) error {
	if use == nil {
		return ErrInvalidPrivateKey
	}
	key, encoding, err := parsePrivateKey(input)
	if err != nil {
		return err
	}
	defer destroyPrivateKey(key)
	return use(key, encoding)
}

func parsePrivateKey(input []byte) (any, Encoding, error) {
	if len(input) == 0 {
		return nil, "", ErrEmptyPrivateKey
	}
	if int64(len(input)) > limits.MaxPrivateKeyBytes {
		return nil, "", ErrPrivateKeyTooLarge
	}

	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return nil, "", ErrEmptyPrivateKey
	}
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		block, rest := pem.Decode(trimmed)
		if block == nil {
			return nil, "", ErrInvalidPrivateKey
		}
		if len(bytes.TrimSpace(rest)) != 0 {
			clear(block.Bytes)
			return nil, "", ErrInvalidPrivateKey
		}
		defer clear(block.Bytes)
		if block.Type == "ENCRYPTED PRIVATE KEY" || legacyPEMEncryption(block.Headers) {
			return nil, "", ErrEncryptedPrivateKey
		}
		if len(block.Headers) != 0 {
			return nil, "", ErrInvalidPrivateKey
		}
		switch block.Type {
		case "PRIVATE KEY":
			return parsePKCS8(block.Bytes, EncodingPKCS8PEM)
		case "RSA PRIVATE KEY":
			return parsePKCS1(block.Bytes, EncodingPKCS1PEM)
		case "EC PRIVATE KEY":
			return parseSEC1(block.Bytes, EncodingSEC1PEM)
		default:
			return nil, "", ErrUnsupportedPrivateKeyFormat
		}
	}

	return parseDER(input)
}

func legacyPEMEncryption(headers map[string]string) bool {
	return headers["DEK-Info"] != "" || strings.Contains(strings.ToUpper(headers["Proc-Type"]), "ENCRYPTED")
}

func parseDER(der []byte) (any, Encoding, error) {
	fields, err := privateKeyFields(der)
	if err != nil {
		return nil, "", err
	}
	if len(fields) < 2 {
		return nil, "", ErrInvalidPrivateKey
	}
	switch {
	case isUniversal(fields[1], asn1.TagSequence):
		return parsePKCS8(der, EncodingPKCS8DER)
	case isUniversal(fields[1], asn1.TagInteger):
		return parsePKCS1(der, EncodingPKCS1DER)
	case isUniversal(fields[1], asn1.TagOctetString):
		return parseSEC1(der, EncodingSEC1DER)
	default:
		return nil, "", ErrInvalidPrivateKey
	}
}

func parsePKCS8(der []byte, encoding Encoding) (any, Encoding, error) {
	fields, err := privateKeyFields(der)
	if err != nil || len(fields) != 3 || !isUniversal(fields[0], asn1.TagInteger) ||
		!isUniversal(fields[1], asn1.TagSequence) || !isUniversal(fields[2], asn1.TagOctetString) {
		return nil, "", ErrInvalidPrivateKey
	}
	if version, ok := integerValue(fields[0]); !ok || version != 0 {
		return nil, "", ErrInvalidPrivateKey
	}
	algorithm, err := validatePKCS8Algorithm(fields[1].Bytes)
	if err != nil {
		return nil, "", err
	}
	var embeddedECFields []asn1.RawValue
	switch {
	case algorithm.Equal(rsaEncryptionOID):
		if err := validatePKCS1Structure(fields[2].Bytes); err != nil {
			return nil, "", err
		}
	case algorithm.Equal(ecPublicKeyOID):
		embeddedECFields, err = validateSEC1Structure(fields[2].Bytes)
		if err != nil {
			return nil, "", err
		}
		outerCurve := ecAlgorithmCurve(fields[1].Bytes)
		if innerCurve, present := sec1NamedCurve(embeddedECFields); present && !innerCurve.Equal(outerCurve) {
			return nil, "", ErrInvalidPrivateKey
		}
	}
	if err := CheckPKCS8Size(der); err != nil {
		return nil, "", err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, "", ErrInvalidPrivateKey
	}
	if err := validatePrivateKey(key); err != nil {
		destroyPrivateKey(key)
		return nil, "", err
	}
	if ecdsaKey, ok := key.(*ecdsa.PrivateKey); ok {
		if err := validateEmbeddedECPublic(embeddedECFields, ecdsaKey); err != nil {
			destroyPrivateKey(key)
			return nil, "", err
		}
	}
	return key, encoding, nil
}

func parsePKCS1(der []byte, encoding Encoding) (any, Encoding, error) {
	if err := validatePKCS1Structure(der); err != nil {
		return nil, "", err
	}
	if err := CheckPKCS1Size(der); err != nil {
		return nil, "", err
	}
	key, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		return nil, "", ErrInvalidPrivateKey
	}
	if err := validatePrivateKey(key); err != nil {
		destroyPrivateKey(key)
		return nil, "", err
	}
	return key, encoding, nil
}

func validatePKCS1Structure(der []byte) error {
	fields, err := privateKeyFields(der)
	if err != nil || (len(fields) != 9 && len(fields) != 10) {
		return ErrInvalidPrivateKey
	}
	for _, field := range fields[:9] {
		if !isUniversal(field, asn1.TagInteger) {
			return ErrInvalidPrivateKey
		}
	}
	if len(fields) == 10 && !isUniversal(fields[9], asn1.TagSequence) {
		return ErrInvalidPrivateKey
	}
	version, ok := integerValue(fields[0])
	if !ok || version != len(fields)-9 {
		return ErrInvalidPrivateKey
	}
	return nil
}

func parseSEC1(der []byte, encoding Encoding) (any, Encoding, error) {
	fields, err := validateSEC1Structure(der)
	if err != nil {
		return nil, "", err
	}
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, "", ErrInvalidPrivateKey
	}
	if err := validatePrivateKey(key); err != nil {
		destroyPrivateKey(key)
		return nil, "", err
	}
	if err := validateEmbeddedECPublic(fields, key); err != nil {
		destroyPrivateKey(key)
		return nil, "", err
	}
	return key, encoding, nil
}

func validateSEC1Structure(der []byte) ([]asn1.RawValue, error) {
	fields, err := privateKeyFields(der)
	if err != nil || len(fields) < 2 || len(fields) > 4 ||
		!isUniversal(fields[0], asn1.TagInteger) || !isUniversal(fields[1], asn1.TagOctetString) {
		return nil, ErrInvalidPrivateKey
	}
	if version, ok := integerValue(fields[0]); !ok || version != 1 {
		return nil, ErrInvalidPrivateKey
	}
	next := 2
	if next < len(fields) && fields[next].Class == asn1.ClassContextSpecific && fields[next].Tag == 0 && fields[next].IsCompound {
		var curve asn1.ObjectIdentifier
		rest, err := asn1.Unmarshal(fields[next].Bytes, &curve)
		if err != nil || len(rest) != 0 {
			return nil, ErrInvalidPrivateKey
		}
		next++
	}
	if next < len(fields) && fields[next].Class == asn1.ClassContextSpecific && fields[next].Tag == 1 && fields[next].IsCompound {
		var embedded asn1.BitString
		rest, err := asn1.Unmarshal(fields[next].Bytes, &embedded)
		if err != nil || len(rest) != 0 || embedded.BitLength != len(embedded.Bytes)*8 {
			return nil, ErrInvalidPrivateKey
		}
		next++
	}
	if next != len(fields) {
		return nil, ErrInvalidPrivateKey
	}
	return fields, nil
}

func validateEmbeddedECPublic(fields []asn1.RawValue, key *ecdsa.PrivateKey) error {
	if key == nil {
		return ErrInvalidPrivateKey
	}
	for _, field := range fields[2:] {
		if field.Class != asn1.ClassContextSpecific || field.Tag != 1 {
			continue
		}
		var embedded asn1.BitString
		rest, err := asn1.Unmarshal(field.Bytes, &embedded)
		if err != nil || len(rest) != 0 || embedded.BitLength != len(embedded.Bytes)*8 {
			return ErrInvalidPrivateKey
		}
		public, err := key.PublicKey.ECDH()
		if err != nil {
			return ErrInvalidPrivateKey
		}
		expected := public.Bytes()
		defer clear(expected)
		if len(expected) != len(embedded.Bytes) || subtle.ConstantTimeCompare(expected, embedded.Bytes) != 1 {
			return ErrInvalidPrivateKey
		}
	}
	return nil
}

func ecAlgorithmCurve(input []byte) asn1.ObjectIdentifier {
	var algorithm asn1.ObjectIdentifier
	parameters, _ := asn1.Unmarshal(input, &algorithm)
	var curve asn1.ObjectIdentifier
	_, _ = asn1.Unmarshal(parameters, &curve)
	return curve
}

func sec1NamedCurve(fields []asn1.RawValue) (asn1.ObjectIdentifier, bool) {
	for _, field := range fields[2:] {
		if field.Class == asn1.ClassContextSpecific && field.Tag == 0 {
			var curve asn1.ObjectIdentifier
			_, _ = asn1.Unmarshal(field.Bytes, &curve)
			return curve, true
		}
	}
	return nil, false
}

func privateKeyFields(der []byte) ([]asn1.RawValue, error) {
	var sequence asn1.RawValue
	rest, err := asn1.Unmarshal(der, &sequence)
	if err != nil || len(rest) != 0 || sequence.Class != asn1.ClassUniversal || sequence.Tag != asn1.TagSequence || !sequence.IsCompound {
		return nil, ErrInvalidPrivateKey
	}
	contents := sequence.Bytes
	fields := make([]asn1.RawValue, 0, 10)
	for len(contents) != 0 {
		if len(fields) == 10 {
			return nil, ErrInvalidPrivateKey
		}
		var field asn1.RawValue
		contents, err = asn1.Unmarshal(contents, &field)
		if err != nil {
			return nil, ErrInvalidPrivateKey
		}
		fields = append(fields, field)
	}
	return fields, nil
}

func isUniversal(value asn1.RawValue, tag int) bool {
	return value.Class == asn1.ClassUniversal && value.Tag == tag
}

func integerValue(value asn1.RawValue) (int, bool) {
	var number int
	rest, err := asn1.Unmarshal(value.FullBytes, &number)
	return number, err == nil && len(rest) == 0
}

func validatePKCS8Algorithm(input []byte) (asn1.ObjectIdentifier, error) {
	var identifier asn1.ObjectIdentifier
	parameters, err := asn1.Unmarshal(input, &identifier)
	if err != nil {
		return nil, ErrInvalidPrivateKey
	}
	switch {
	case identifier.Equal(rsaEncryptionOID):
		if !bytes.Equal(parameters, []byte{0x05, 0x00}) {
			return nil, ErrInvalidPrivateKey
		}
	case identifier.Equal(ecPublicKeyOID):
		var curve asn1.ObjectIdentifier
		rest, err := asn1.Unmarshal(parameters, &curve)
		if err != nil || len(rest) != 0 {
			return nil, ErrInvalidPrivateKey
		}
	case identifier.Equal(ed25519OID):
		if len(parameters) != 0 {
			return nil, ErrInvalidPrivateKey
		}
	default:
		return nil, ErrUnsupportedPrivateKey
	}
	return identifier, nil
}

func validatePrivateKey(key any) error {
	switch value := key.(type) {
	case *rsa.PrivateKey:
		if value == nil || value.N == nil || value.N.BitLen() > limits.MaxRSAKeyBits {
			return ErrPrivateKeyResourceLimit
		}
		if err := value.Validate(); err != nil {
			return ErrInvalidPrivateKey
		}
		return nil
	case *ecdsa.PrivateKey:
		if value == nil || value.Curve == nil || value.Curve.Params() == nil || value.Curve.Params().BitSize > limits.MaxRSAKeyBits {
			return ErrInvalidPrivateKey
		}
		raw, err := value.Bytes()
		if err != nil {
			return ErrInvalidPrivateKey
		}
		clear(raw)
		return nil
	case ed25519.PrivateKey:
		if len(value) != ed25519.PrivateKeySize {
			return ErrInvalidPrivateKey
		}
		return nil
	default:
		return ErrUnsupportedPrivateKey
	}
}

func publicKey(key any) (crypto.PublicKey, bool) {
	signer, ok := key.(crypto.Signer)
	if !ok || signer == nil {
		return nil, false
	}
	return signer.Public(), true
}

func privateKeyAlgorithm(key any) string {
	switch key.(type) {
	case *rsa.PrivateKey:
		return "RSA"
	case *ecdsa.PrivateKey:
		return "ECDSA"
	case ed25519.PrivateKey:
		return "Ed25519"
	default:
		return "unknown"
	}
}

func publicKeyDetails(key any) (int, string) {
	switch value := key.(type) {
	case *rsa.PublicKey:
		if value != nil && value.N != nil {
			return value.N.BitLen(), ""
		}
	case *ecdsa.PublicKey:
		if value != nil && value.Curve != nil && value.Curve.Params() != nil {
			return value.Curve.Params().BitSize, value.Curve.Params().Name
		}
	case ed25519.PublicKey:
		return len(value) * 8, ""
	}
	return 0, ""
}

// wipe zeroes every word in x's array, then sets x to zero. SetInt64(0)
// alone only shortens x: the words of the secret would stay in its array.
func wipe(x *big.Int) {
	if x == nil {
		return
	}
	words := x.Bits()
	clear(words[:cap(words)])
	x.SetInt64(0)
}

// destroyPrivateKey clears what Go exposes of a parsed private key. It is
// best effort: copies inside the standard library cannot be reached, which
// is why the browser parses keys only in a one-shot worker (ADR 0106).
func destroyPrivateKey(key any) {
	switch value := key.(type) {
	case *rsa.PrivateKey:
		if value == nil {
			return
		}
		wipe(value.D)
		for _, prime := range value.Primes {
			wipe(prime)
		}
		for _, item := range []*big.Int{value.Precomputed.Dp, value.Precomputed.Dq, value.Precomputed.Qinv} {
			wipe(item)
		}
		//lint:ignore SA1019 Clearing legacy exported CRT fields is required for best-effort erasure.
		for _, item := range value.Precomputed.CRTValues {
			for _, component := range []*big.Int{item.Exp, item.Coeff, item.R} {
				wipe(component)
			}
		}
		value.Precomputed = rsa.PrecomputedValues{}
	case *ecdsa.PrivateKey:
		if value == nil {
			return
		}
		//lint:ignore SA1019 Clearing the exported private scalar is required for best-effort erasure.
		wipe(value.D)
	case ed25519.PrivateKey:
		clear(value)
	}
}

func colonHex(value []byte) string {
	encoded := strings.ToUpper(hex.EncodeToString(value))
	var builder strings.Builder
	builder.Grow(len(encoded) + len(encoded)/2)
	for index := 0; index < len(encoded); index += 2 {
		if index != 0 {
			builder.WriteByte(':')
		}
		builder.WriteString(encoded[index : index+2])
	}
	return builder.String()
}
