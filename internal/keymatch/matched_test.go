package keymatch

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"
)

// The server signs with the key it is given for as long as it runs, so the key
// still works after the call, and one of another certificate never comes out.
func TestAMatchedKeyStaysTheCallersAndAnotherIsRefused(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	strong, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, edwards, _ := ed25519.GenerateKey(rand.Reader)
	pkcs8 := func(key any) []byte {
		t.Helper()
		out, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	digest := sha256.Sum256([]byte("a handshake"))
	for _, key := range []crypto.Signer{ec, strong} {
		file := pkcs8(key)
		certificate, signer, err := MatchedKey(testCertificate(t, key), file)
		clear(file)
		if err != nil || certificate == nil {
			t.Fatalf("%T: %v", key, err)
		}
		signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			t.Fatalf("%T does not sign: %v", key, err)
		}
		switch public := certificate.PublicKey.(type) {
		case *ecdsa.PublicKey:
			if !ecdsa.VerifyASN1(public, digest[:], signature) {
				t.Fatal("the P-256 key signs for another certificate")
			}
		case *rsa.PublicKey:
			if err := rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature); err != nil {
				t.Fatal("the RSA key signs for another certificate")
			}
		}
	}
	for want, key := range map[error]any{ErrKeyMismatch: other, ErrInvalidPrivateKey: nil} {
		file := []byte("not a key")
		if key != nil {
			file = pkcs8(key)
		}
		if certificate, signer, err := MatchedKey(testCertificate(t, ec), file); !errors.Is(err, want) || certificate != nil || signer != nil {
			t.Fatalf("%v: %v %v %v", want, certificate, signer, err)
		}
	}
	if _, signer, err := MatchedKey(testCertificate(t, ec), pkcs8(edwards)); !errors.Is(err, ErrKeyMismatch) || signer != nil {
		t.Fatalf("a key of another kind: %v", err)
	}
	if _, signer, err := MatchedKey([]byte("no certificate"), pkcs8(ec)); !errors.Is(err, ErrInvalidCertificate) || signer != nil {
		t.Fatalf("no certificate: %v", err)
	}
}
