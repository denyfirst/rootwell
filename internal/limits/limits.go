// Package limits defines resource limits shared by Rootwell's input boundaries.
package limits

const (
	// MaxInputBytes is the largest single object Rootwell will read into memory.
	MaxInputBytes int64 = 16 << 20
	// MaxPrivateKeyBytes is deliberately smaller than the public-object limit.
	// Supported private-key encodings are normally only a few KiB; this bound
	// reduces parser work on attacker-controlled big integers while leaving
	// generous room for the largest key Rootwell accepts.
	MaxPrivateKeyBytes int64 = 64 << 10
	// MaxRSAKeyBits bounds every RSA key Rootwell reads: a private key, and
	// the public key of a certificate or a request, before any signature is
	// checked against it, since a check costs the square of the key's size.
	// It is the limit Go's own TLS puts on the keys a server sends. Every
	// number of a private key is held to it, before anything calculates
	// with them (keymatch.CheckPKCS1Size).
	MaxRSAKeyBits = 8192
	// MaxMetadataTextBytes limits certificate-derived text before terminal
	// escaping can amplify it.
	MaxMetadataTextBytes = 1 << 20
	// MaxMetadataValues limits the names, uses and extensions a certificate
	// may list. They are counted before it is read (certinspect).
	MaxMetadataValues = 4096
	// MaxCertificatesPerBundle bounds trust and intermediate bundle work.
	MaxCertificatesPerBundle = 64
)
