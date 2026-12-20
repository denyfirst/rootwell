package legacypemkey

import (
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"

	"github.com/denyfirst/rootwell/internal/limits"
)

// A large key is named, not called a wrong password, and is never calculated
// with: a factor of 180,000 bits kept this reader busy for seconds.
func TestAKeyTooLargeIsNamed(t *testing.T) {
	number := func(bits int) *big.Int {
		n := new(big.Int).SetBit(new(big.Int), bits-1, 1)
		return n.SetBit(n, 0, 1)
	}
	one := big.NewInt(1)
	for name, sizes := range map[string][2]int{
		"modulus, one bit over": {limits.MaxRSAKeyBits + 1, 64},
		"factor, one bit over":  {2048, limits.MaxRSAKeyBits + 1},
		"modulus of 180,000":    {180_000, 64},
		"factor of 180,000":     {2048, 180_000},
	} {
		der, err := asn1.Marshal(struct {
			Version             int
			N                   *big.Int
			E                   int
			D, P, Q, Dp, Dq, Qi *big.Int
		}{0, number(sizes[0]), 65537, one, number(sizes[1]), one, one, one, one})
		if err != nil {
			t.Fatal(err)
		}
		for cipher, kind := range allCiphers {
			block := encrypt(t, "RSA PRIVATE KEY", der, kind)
			if got, err := Decrypt(block, []byte(password)); !errors.Is(err, ErrKeyTooLarge) || got != nil {
				t.Errorf("%s, %s: %v", name, cipher, err)
			}
			if got, err := Decrypt(block, []byte("another password")); errors.Is(err, ErrKeyTooLarge) || err == nil || got != nil {
				t.Errorf("%s, %s, wrong password: %v", name, cipher, err)
			}
		}
	}
}
