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
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/youmark/pkcs8"

	"github.com/denyfirst/rootwell/internal/keymatch"
)

const lockPassword = "test-only-current-password"

func der(t testing.TB, value any) []byte {
	t.Helper()
	out, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// lock encrypts whole blocks in the one accepted profile, whatever they hold,
// so a test chooses the padding too.
func lock(t testing.TB, blocks []byte) []byte {
	t.Helper()
	salt, iv := bytes.Repeat([]byte{7}, 16), bytes.Repeat([]byte{9}, 16)
	key, err := pbkdf2.Key(sha256.New, lockPassword, salt, 1000, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(blocks))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, blocks)
	null := asn1.NullRawValue
	kdf := der(t, struct {
		Salt       []byte
		Iterations int
		PRF        pkix.AlgorithmIdentifier
	}{salt, 1000, pkix.AlgorithmIdentifier{Algorithm: oidSHA256, Parameters: null}})
	params := der(t, []pkix.AlgorithmIdentifier{
		{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: kdf}},
		{Algorithm: oidAES256CBC, Parameters: asn1.RawValue{FullBytes: der(t, iv)}},
	})
	return der(t, struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}{pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: params}}, out})
}

func padded(plain []byte) []byte {
	n := 16 - len(plain)%16
	return append(bytes.Clone(plain), bytes.Repeat([]byte{byte(n)}, n)...)
}

type pkcs8Key struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
	Attributes asn1.RawValue `asn1:"optional"`
}

// largeKey is a PKCS#8 RSA key whose modulus is bits bits long and whose
// private half never existed.
func largeKey(t testing.TB, bits int) []byte {
	t.Helper()
	n := new(big.Int).SetBit(new(big.Int), bits-1, 1)
	n.SetBit(n, 0, 1)
	one := big.NewInt(1)
	pkcs1 := der(t, struct {
		Version             int
		N                   *big.Int
		E                   int
		D, P, Q, Dp, Dq, Qi *big.Int
	}{0, n, 65537, one, one, one, one, one, one})
	return der(t, pkcs8Key{Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, Parameters: asn1.NullRawValue}, PrivateKey: pkcs1})
}

// A key too large is named as that, locked or not, with the right password:
// it took 5 s to be called a wrong password.
func TestAKeyTooLargeIsNamedAndNeverCalledAWrongPassword(t *testing.T) {
	right := []byte(lockPassword)
	for _, bits := range []int{8193, 300_000} {
		plain := largeKey(t, bits)
		locked := lock(t, padded(plain))
		for name, input := range map[string]struct {
			key, password []byte
		}{
			"plain DER":       {plain, nil},
			"plain PEM":       {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: plain}), nil},
			"locked DER":      {locked, right},
			"locked PEM":      {pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: locked}), right},
			"locked, trailer": {lock(t, padded(append(bytes.Clone(plain), 0, 0))), right},
		} {
			if _, err := InspectWithPassword(input.key, input.password); !errors.Is(err, ErrInputKeyTooLarge) {
				t.Errorf("%d bits, %s: Inspect = %v", bits, name, err)
			}
			output, file, err := Export(input.key, strings.Repeat("AA:", 31)+"AA", input.password, "pkcs8-pem", nil)
			if !errors.Is(err, ErrInputKeyTooLarge) || output != nil || file != "" {
				t.Errorf("%d bits, %s: Export = %v", bits, name, err)
			}
			if err := WithInputKey(input.key, input.password, func(any, keymatch.Encoding) error { t.Error("the key was lent"); return nil }); !errors.Is(err, ErrInputKeyTooLarge) {
				t.Errorf("%d bits, %s: WithInputKey = %v", bits, name, err)
			}
		}
		if _, err := InspectWithPassword(locked, []byte("another password")); !errors.Is(err, ErrInputPasswordWrong) {
			t.Errorf("%d bits, wrong password: %v", bits, err)
		}
	}
}

// What came out of a locked key is gone once it was used or refused, whatever
// it was.
func TestWhatComesOutOfALockedKeyIsCleared(t *testing.T) {
	key := testInputs(t, testKey(t, "ECDSA"))["pkcs8-der"]
	gone := func(name string, plain []byte) {
		t.Helper()
		if len(plain) == 0 || !bytes.Equal(plain, make([]byte, len(plain))) {
			t.Errorf("%s: what came out of the locked key is still there", name)
		}
	}
	used, calls := bytes.Clone(key), 0
	if err := withOpened(used, "", func(any, keymatch.Encoding) error { calls++; return nil }); err != nil || calls != 1 {
		t.Fatalf("a whole key: %v, lent %d times", err, calls)
	}
	gone("a key that was used", used)
	for name, refused := range map[string][]byte{"no key": []byte("not a key"), "a large key": largeKey(t, 8193)} {
		refused = bytes.Clone(refused)
		if err := withOpened(refused, "", func(any, keymatch.Encoding) error { t.Error("lent"); return nil }); err == nil {
			t.Fatalf("%s was accepted", name)
		}
		gone(name, refused)
	}
	for name, plain := range map[string][]byte{
		"no padding":       append(bytes.Repeat([]byte{7}, 15), 0),
		"too much padding": append(bytes.Repeat([]byte{7}, 15), 17),
		"uneven padding":   append(bytes.Repeat([]byte{7}, 13), 2, 3, 3),
	} {
		if out, err := unpad(plain); out != nil || !errors.Is(err, ErrInputPasswordWrong) {
			t.Fatalf("%s: %v", name, err)
		}
		gone(name, plain)
	}
}

// What opens is a key with its padding. Anything else is a wrong password,
// since a wrong password is right about the padding once in 256 tries.
func TestOnlyAKeyWithItsPaddingOpens(t *testing.T) {
	right := []byte(lockPassword)
	plain := testInputs(t, testKey(t, "ECDSA"))["pkcs8-der"]
	want, err := Inspect(plain)
	if err != nil {
		t.Fatal(err)
	}
	opens := func(name string, key []byte) {
		t.Helper()
		got, err := InspectWithPassword(lock(t, padded(key)), right)
		if err != nil || got.PublicFingerprint != want.PublicFingerprint {
			t.Errorf("%s: %v", name, err)
		}
	}
	opens("a key", plain)
	// Attributes after the key, as Windows writes them, at every length of
	// the last block: the padding is 1 to 16 bytes.
	var parts pkcs8Key
	if _, err := asn1.Unmarshal(plain, &parts); err != nil {
		t.Fatal(err)
	}
	for extra := range 16 {
		parts.Attributes = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: der(t, make([]byte, extra))}
		opens("attributes", der(t, parts))
	}
	whole := padded(plain)
	last := len(whole) - 1
	filled := int(whole[last])
	change := func(at int, to byte) []byte {
		out := bytes.Clone(whole)
		out[at] = to
		return out
	}
	if filled < 2 {
		t.Fatalf("the fixture's padding is %d bytes; the test needs two", filled)
	}
	for name, blocks := range map[string][]byte{
		"padding of 0":   change(last, 0),
		"padding of 17":  change(last, 17),
		"padding of 255": change(last, 255),
		// Every byte of it agrees, and it is still a block too long.
		"a block of padding more":    append(bytes.Clone(plain), bytes.Repeat([]byte{byte(filled) + 16}, filled+16)...),
		"more padding than there is": append(make([]byte, 15), 200),
		"padding that disagrees":     change(last-1, byte(filled)+1),
		"padding and no key":         bytes.Repeat([]byte{16}, 16),
		"no key":                     padded([]byte("not a key at all")),
		"a key cut short":            padded(plain[:len(plain)-3]),
	} {
		if _, err := InspectWithPassword(lock(t, blocks), right); !errors.Is(err, ErrInputPasswordWrong) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An RSA key in PKCS#1 or an EC key in SEC 1 is no PKCS#8 key, even locked.
func TestALockedKeyOfAnotherFormIsRefused(t *testing.T) {
	for kind, form := range map[string]string{"RSA": "pkcs1-der", "ECDSA": "sec1-der"} {
		input := testInputs(t, testKey(t, kind))[form]
		if input == nil {
			t.Fatalf("no %s fixture", form)
		}
		if _, err := x509.ParsePKCS8PrivateKey(input); err == nil {
			t.Fatal("the fixture is PKCS#8")
		}
		if _, err := InspectWithPassword(lock(t, padded(input)), []byte(lockPassword)); !errors.Is(err, ErrInputPasswordWrong) {
			t.Errorf("%s: %v", form, err)
		}
	}
}

// The cipher takes one block of start value and whole blocks of data, and
// panics at anything else. Both lengths come from the file. Rootwell reads
// them before it decrypts; the library, which only reads back what Rootwell
// wrote, panicked itself until 29 December 2026 (ADR 0134).
func TestALockedKeyOfTheWrongLengthIsRefused(t *testing.T) {
	password := []byte(lockPassword)
	whole := lock(t, padded(testInputs(t, testKey(t, "ECDSA"))["pkcs8-der"]))
	good, err := InspectWithPassword(whole, password)
	if err != nil {
		t.Fatalf("the key as it was: %v", err)
	}
	if _, _, err := Export(whole, good.PublicFingerprint, password, "pkcs8-pem", nil); err != nil {
		t.Fatalf("the key as it was, exported: %v", err)
	}
	type scheme struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters []byte
	}
	type locked struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters struct {
				KDF    asn1.RawValue
				Cipher scheme
			}
		}
		Data []byte
	}
	read := func(change func(*locked)) []byte {
		t.Helper()
		var key locked
		if rest, err := asn1.Unmarshal(whole, &key); err != nil || len(rest) != 0 {
			t.Fatalf("the fixture does not read: %v", err)
		}
		change(&key)
		return der(t, key)
	}
	if !bytes.Equal(read(func(*locked) {}), whole) {
		t.Fatal("the fixture is written back as something else")
	}
	damaged := map[string][]byte{}
	for _, n := range []int{0, 8, 15, 17, 32} {
		damaged[fmt.Sprintf("a start value of %d bytes", n)] = read(func(key *locked) { key.Algorithm.Parameters.Cipher.Parameters = make([]byte, n) })
	}
	for _, n := range []int{0, 1, 15, 17, 33} {
		damaged[fmt.Sprintf("%d bytes of data", n)] = read(func(key *locked) { key.Data = make([]byte, n) })
	}
	for name, key := range damaged {
		t.Run(name, func(t *testing.T) {
			for form, input := range map[string][]byte{"DER": key, "PEM": pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: key})} {
				if _, err := InspectWithPassword(input, password); !errors.Is(err, ErrInvalid) {
					t.Errorf("Inspect, %s: %v", form, err)
				}
				if out, name, err := Export(input, good.PublicFingerprint, password, "pkcs8-pem", nil); !errors.Is(err, ErrInvalid) || out != nil || name != "" {
					t.Errorf("Export, %s: %v", form, err)
				}
			}
			if _, err := pkcs8.ParsePKCS8PrivateKey(key, password); err == nil {
				t.Error("the library opened it")
			}
		})
	}
}
