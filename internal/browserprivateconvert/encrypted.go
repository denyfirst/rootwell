package browserprivateconvert

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"

	"github.com/denyfirst/rootwell/internal/keymatch"
	"github.com/denyfirst/rootwell/internal/limits"
)

var (
	oidPBES2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidSHA256    = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidAES256CBC = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

// encryptedKey is one EncryptedPrivateKeyInfo of the only profile read:
// PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC, its KDF work capped.
type encryptedKey struct {
	ciphertext, salt, iv []byte
	iterations           int
}

// open decrypts the key with the standard library and returns its PKCS#8
// DER, which the caller must clear. It parses nothing: the size of what came
// out is checked before any key parser sees it. A padding that does not fit
// means the password is wrong.
func (k encryptedKey) open(password []byte) ([]byte, error) {
	derived, err := pbkdf2.Key(sha256.New, string(password), k.salt, k.iterations, 32)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(derived)
	block, err := aes.NewCipher(derived)
	if err != nil || len(k.iv) != aes.BlockSize || len(k.ciphertext) == 0 || len(k.ciphertext)%aes.BlockSize != 0 {
		return nil, ErrInvalid
	}
	plain := make([]byte, len(k.ciphertext))
	cipher.NewCBCDecrypter(block, k.iv).CryptBlocks(plain, k.ciphertext)
	return unpad(plain)
}

// unpad returns plain without its padding, or clears it when it has none: the
// password was wrong.
func unpad(plain []byte) ([]byte, error) {
	padding := int(plain[len(plain)-1])
	if padding == 0 || padding > aes.BlockSize ||
		!bytes.Equal(plain[len(plain)-padding:], bytes.Repeat([]byte{byte(padding)}, padding)) {
		clear(plain)
		return nil, ErrInputPasswordWrong
	}
	return plain[:len(plain)-padding], nil
}

// encryptedDER recognises one encrypted PKCS#8 key, PEM or DER, of the
// bounded profile. Its KDF work is capped before any password is tried.
func encryptedDER(input []byte) (encryptedKey, keymatch.Encoding, bool, error) {
	if len(input) == 0 || int64(len(input)) > limits.MaxPrivateKeyBytes {
		return encryptedKey{}, "", false, ErrInvalid
	}
	trimmed := bytes.TrimSpace(input)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		block, rest := pem.Decode(trimmed)
		if block == nil {
			return encryptedKey{}, "", false, ErrInvalid
		}
		defer clear(block.Bytes)
		if block.Type != "ENCRYPTED PRIVATE KEY" {
			return encryptedKey{}, "", false, nil
		}
		if len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return encryptedKey{}, "", false, ErrInvalid
		}
		key, ok := encryptedProfile(block.Bytes)
		if !ok {
			return encryptedKey{}, "", false, ErrInvalid
		}
		return key, keymatch.Encoding("encrypted-pkcs8-pem"), true, nil
	}
	key, ok := encryptedProfile(input)
	if !ok {
		return encryptedKey{}, "", false, nil
	}
	return key, keymatch.Encoding("encrypted-pkcs8-der"), true, nil
}

func sequenceFields(input []byte, count int) ([][]byte, bool) {
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(input, &outer)
	if err != nil || len(rest) != 0 || outer.Class != asn1.ClassUniversal || outer.Tag != asn1.TagSequence || !outer.IsCompound {
		return nil, false
	}
	fields := make([][]byte, 0, count)
	for content := outer.Bytes; len(content) != 0; {
		if len(fields) == count {
			return nil, false
		}
		var field asn1.RawValue
		content, err = asn1.Unmarshal(content, &field)
		if err != nil {
			return nil, false
		}
		fields = append(fields, field.FullBytes)
	}
	return fields, len(fields) == count
}

func algorithm(input []byte) (pkix.AlgorithmIdentifier, bool) {
	var result pkix.AlgorithmIdentifier
	fields, ok := sequenceFields(input, 2)
	if !ok {
		return result, false
	}
	rest, err := asn1.Unmarshal(input, &result)
	return result, err == nil && len(rest) == 0 && len(fields) == 2
}

// encryptedProfile reads the one accepted profile and nothing near it. The
// values it returns are copies of the input's.
func encryptedProfile(input []byte) (encryptedKey, bool) {
	var key encryptedKey
	outer, ok := sequenceFields(input, 2)
	if !ok {
		return encryptedKey{}, false
	}
	encAlg, ok := algorithm(outer[0])
	if !ok || !encAlg.Algorithm.Equal(oidPBES2) {
		return encryptedKey{}, false
	}
	rest, err := asn1.Unmarshal(outer[1], &key.ciphertext)
	if err != nil || len(rest) != 0 || len(key.ciphertext) < 16 || len(key.ciphertext) > int(limits.MaxPrivateKeyBytes) || len(key.ciphertext)%16 != 0 {
		return encryptedKey{}, false
	}
	params, ok := sequenceFields(encAlg.Parameters.FullBytes, 2)
	if !ok {
		return encryptedKey{}, false
	}
	kdf, ok := algorithm(params[0])
	if !ok || !kdf.Algorithm.Equal(oidPBKDF2) {
		return encryptedKey{}, false
	}
	kdfParams, ok := sequenceFields(kdf.Parameters.FullBytes, 3)
	if !ok {
		return encryptedKey{}, false
	}
	rest, err = asn1.Unmarshal(kdfParams[0], &key.salt)
	if err != nil || len(rest) != 0 || len(key.salt) < 8 || len(key.salt) > 32 {
		return encryptedKey{}, false
	}
	rest, err = asn1.Unmarshal(kdfParams[1], &key.iterations)
	if err != nil || len(rest) != 0 || key.iterations < 1 || key.iterations > 1_000_000 {
		return encryptedKey{}, false
	}
	prf, ok := algorithm(kdfParams[2])
	if !ok || !prf.Algorithm.Equal(oidSHA256) || !bytes.Equal(prf.Parameters.FullBytes, []byte{0x05, 0x00}) {
		return encryptedKey{}, false
	}
	encryption, ok := algorithm(params[1])
	if !ok || !encryption.Algorithm.Equal(oidAES256CBC) {
		return encryptedKey{}, false
	}
	rest, err = asn1.Unmarshal(encryption.Parameters.FullBytes, &key.iv)
	if err != nil || len(rest) != 0 || len(key.iv) != 16 {
		return encryptedKey{}, false
	}
	return key, true
}

func withInputKey(input, password []byte, use func(any, keymatch.Encoding) error) error {
	locked, encoding, encrypted, err := encryptedDER(input)
	if err != nil {
		return ErrInvalid
	}
	if !encrypted {
		if len(password) != 0 {
			return ErrInvalid
		}
		return sized(keymatch.WithPrivateKey(input, use))
	}
	if len(password) == 0 {
		return ErrInputPasswordRequired
	}
	if len(password) > 256 {
		return ErrInvalid
	}
	der, err := locked.open(password)
	if err != nil {
		return err
	}
	return withOpened(der, encoding, use)
}

// withOpened lends the key in der, which came out of an encrypted one, and
// clears der whatever comes of it.
func withOpened(der []byte, encoding keymatch.Encoding, use func(any, keymatch.Encoding) error) error {
	defer clear(der)
	// With a wrong password the padding is still right about once in 256
	// tries, so contents that are no key mean a wrong password too.
	switch err := keymatch.CheckPKCS8Size(der); {
	case errors.Is(err, keymatch.ErrPrivateKeyResourceLimit):
		return ErrInputKeyTooLarge
	case err != nil:
		return ErrInputPasswordWrong
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return ErrInputPasswordWrong
	}
	defer keymatch.ClearParsedKey(key)
	plain, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil || len(plain) > int(limits.MaxPrivateKeyBytes) {
		clear(plain)
		return ErrInvalid
	}
	defer clear(plain)
	return sized(keymatch.WithPrivateKey(plain, func(validated any, _ keymatch.Encoding) error { return use(validated, encoding) }))
}

// sized names a key refused for its size in this package's words.
func sized(err error) error {
	if errors.Is(err, keymatch.ErrPrivateKeyResourceLimit) {
		return ErrInputKeyTooLarge
	}
	return err
}

// WithInputKey lends one strictly validated private key to an internal
// operation. Encrypted input is limited to the bounded profile above. The
// callback must neither retain the key nor expose it in errors or output.
func WithInputKey(input, password []byte, use func(any, keymatch.Encoding) error) error {
	if use == nil {
		return ErrInvalid
	}
	return withInputKey(input, password, use)
}
