package certinspect

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestEveryKindOfNameIsCounted(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dns := func(name string) asn1.RawValue {
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(name)}
	}
	other := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 8, Bytes: []byte{42, 3}} // a registered ID
	names := func(all ...asn1.RawValue) []byte {
		b, err := asn1.Marshal(all)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, test := range []struct {
		name  string
		value []byte
		ips   []net.IP
		want  int
	}{
		{"none", nil, nil, 0},
		{"an address", nil, []net.IP{net.IPv4(192, 0, 2, 7)}, 1},
		{"two names", names(dns("a.example"), dns("b.example")), nil, 2},
		{"a name and one Go passes over", names(dns("a.example"), other), nil, 2},
	} {
		template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IPAddresses: test.ips}
		if test.value != nil {
			template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: test.value}}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := ParseDER(der)
		if err != nil {
			t.Fatal(err)
		}
		if got := CountNames(c); got != test.want {
			t.Errorf("%s: %d names", test.name, got)
		}
	}
	for _, value := range [][]byte{{}, {0x30, 0x05}, append(names(dns("a.example")), 0)} {
		if got := CountNames(&x509.Certificate{Extensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: value}}}); got != -1 {
			t.Errorf("%x was counted: %d", value, got)
		}
	}
}
