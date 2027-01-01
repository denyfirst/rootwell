// Package dnsname holds the rules for the DNS names a renewal works with: the
// names of a certificate, and the names of the records that prove them.
//
// All are in small letters, as DNS servers send them, with no trailing dot, so
// they are compared exactly.
package dnsname

import (
	"slices"
	"strings"
)

const (
	// MaxName is the longest name, in bytes, without the trailing dot.
	MaxName = 253
	// MaxNames is how many names one certificate may hold here.
	MaxNames = 25
	// challenge is the label under which a name is proven (RFC 8555).
	challenge = "_acme-challenge"
)

// Certificate reports whether name can stand in a certificate that Let's Encrypt
// gives: a DNS name of two labels or more in letters, digits and hyphens, with
// "*." before it for a wildcard. An address is not one.
func Certificate(name string) bool {
	name = strings.TrimPrefix(name, "*.")
	if !labels(name, false) {
		return false
	}
	// The last label of a public name is never made of digits alone, and that of
	// an IPv4 address always is.
	last := name[strings.LastIndexByte(name, '.')+1:]
	return strings.ContainsFunc(last, func(r rune) bool { return r >= 'a' && r <= 'z' })
}

// Certificates reports whether names can be the names of one certificate: from
// one to MaxNames, each a Certificate name, sorted, none twice, and none that a
// wildcard beside it speaks for.
func Certificates(names []string) bool {
	if len(names) == 0 || len(names) > MaxNames {
		return false
	}
	for i, name := range names {
		if !Certificate(name) || i > 0 && names[i-1] >= name || spokenFor(name, names) {
			return false
		}
	}
	return true
}

// spokenFor reports whether a wildcard in names speaks for name.
func spokenFor(name string, names []string) bool {
	first, rest, _ := strings.Cut(name, ".")
	return first != "*" && slices.Contains(names, "*."+rest)
}

// Needed returns names, sorted, without those that a wildcard among them speaks for:
// Let's Encrypt refuses an order that has both, and the certificate is good for them
// all the same.
func Needed(names []string) []string {
	all := Sorted(names)
	return slices.DeleteFunc(slices.Clone(all), func(name string) bool { return spokenFor(name, all) })
}

// Sorted returns names sorted, each once.
func Sorted(names []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(names)))
}

// Challenge is the record that proves name. A wildcard is proven at the name it
// is under.
func Challenge(name string) string {
	return challenge + "." + strings.TrimPrefix(name, "*.")
}

// IsChallenge reports whether sub, a name inside a zone, is one that only proofs
// are written at.
func IsChallenge(sub string) bool {
	first, _, _ := strings.Cut(sub, ".")
	return first == challenge
}

// ForProofs reports whether record is one in zone that only proofs are written at:
// a name that begins with _acme-challenge, or any in a zone whose own name does.
func ForProofs(record, zone string) bool {
	_, inside := Under(record, zone)
	return inside && Record(record) && (IsChallenge(record) || IsChallenge(zone))
}

// Record reports whether name can own a record that is followed or written. Its
// labels may also hold underscores.
func Record(name string) bool { return labels(name, true) }

// labels holds name to the shared rule: two labels or more, each of 1 to 63 bytes
// of small letters, digits and hyphens (and underscores where they are allowed),
// neither starting nor ending with a hyphen.
func labels(name string, underscore bool) bool {
	if len(name) > MaxName || !strings.Contains(name, ".") {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || underscore && c == '_') {
				return false
			}
		}
	}
	return true
}

// Under reports whether name is zone itself or a name inside it, and returns the
// part of name before the zone: "" for the zone itself.
func Under(name, zone string) (string, bool) {
	if name == zone {
		return "", true
	}
	sub, ok := strings.CutSuffix(name, "."+zone)
	if !ok || sub == "" {
		return "", false
	}
	return sub, true
}

// Proof reports whether value is one that proves a name: a SHA-256 hash in
// base64url, 43 characters (RFC 8555).
func Proof(value string) bool {
	if len(value) != 43 {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
