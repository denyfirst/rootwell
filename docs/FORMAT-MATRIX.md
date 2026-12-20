# Workbench v0.1 format matrix

This is a scope boundary, not a promise that every listed operation already
exists. `planned` means implementation and its security tests are still
required. Anything not listed is unsupported and must fail explicitly.

## Initial certificate-library custody (ADR 0046; ADR 0047 updates below)

The Linux ready-session library accepts one strict PEM/DER certificate
(.pem/.crt/.cer/.der, content determines encoding), <=96 KiB encoded /64 KiB
DER, and optionally its matching leaf private key <=64 KiB. Key inputs reuse
the PKCS#8, RSA PKCS#1, EC SEC1 and bounded encrypted-PKCS#8 profiles below.
CA private keys and PFX input are refused here, a CA key by name (ADR 0096);
use the separate Workbench PFX workflow. A certificate without a key can
still be stored.

Library download initially supports certificate PEM or an unencrypted ZIP
containing certificate PEM and password-encrypted PKCS#8 PEM key. Private
download needs fresh instance authentication and a separate output password.
Other formats are on the Convert page; custody does not implicitly reveal
or export plaintext keys. Native Windows is a read-only synthetic preview.
SSH/PGP rows below are historical deferred ideas, outside current Rootwell scope.

For a single public browser export, `.crt` and `.cer` are allowed filename
extensions for either PEM or DER certificate bytes; they are not separate
encodings. `.pem` is paired only with PEM and `.der` only with DER.
Browser Explore accepts 1–8 public files, each parsed separately, with a
16 MiB/64-certificate combined limit and no trust inference. CLI `explore`
still accepts one file.

| Object | Encoding/container | Inspect | Match | Verify | Convert/write | v0.1 notes |
|---|---|---:|---:|---:|---:|---|
| X.509 certificate | PEM | implemented (single) | implemented | implemented (TLS server) | browser public-only export and CLI PEM/DER conversion | exactly one header-free `CERTIFICATE` block |
| X.509 certificate | DER | implemented (single) | implemented | implemented (TLS server) | browser public-only export and CLI PEM/DER conversion | exactly one certificate; trailing data rejected |
| Certificate chain | PEM bundle | implemented (CLI/browser `explore`) | n/a | implemented (CLI explicit roots/intermediates) | browser export of one selected public certificate; other conversions planned | exploration is not trust verification; order is not a trust signal |
| CSR / PKCS#10 | PEM | browser Request certificate; Inspect shows its names and key | returned-certificate key/SAN comparison | n/a | browser generation and PEM/DER export | one signature-checked DNS/IP request; 64 KiB; unknown attributes/extensions refused |
| CSR / PKCS#10 | DER | browser Request certificate | returned-certificate key/SAN comparison | n/a | browser generation and PEM/DER export | exact object; same bounded profile; comparison is not trust |
| RSA private key | unencrypted PKCS#8 PEM/DER | browser format summary | implemented | n/a | encrypted PKCS#8 PEM default; opt-in plaintext PKCS#8/PKCS#1 PEM/DER | separate modern PFX creation also accepts matching bounded encrypted PKCS#8 input |
| ECDSA private key | unencrypted PKCS#8 PEM/DER | browser format summary | implemented | n/a | encrypted PKCS#8 PEM default; opt-in plaintext PKCS#8/SEC1 PEM/DER | separate modern PFX creation also accepts matching bounded encrypted PKCS#8 input |
| Ed25519 private key | unencrypted PKCS#8 PEM/DER | browser format summary | implemented | n/a | encrypted PKCS#8 PEM default; opt-in plaintext PKCS#8 PEM/DER | no PKCS#1/SEC1 target exists for Ed25519 |
| RSA private key | unencrypted PKCS#1 PEM/DER | browser format summary | implemented | n/a | same compatible private targets | plaintext requires explicit warning |
| ECDSA private key | unencrypted SEC1 PEM/DER | browser format summary | implemented | n/a | same compatible private targets | plaintext requires explicit warning |
| RSA/ECDSA/Ed25519 private key | encrypted PKCS#8 PEM/DER, bounded PBES2/PBKDF2-SHA256/AES-256-CBC | browser password-gated public summary | n/a | n/a | same compatible private targets | input password distinct from output password; unsupported profiles refused |
| Certificate and key bundle | PKCS#12/PFX | offline CLI and browser public summary for the bounded profile of ADR 0089 | matching cert/key checked, not a separate Match command | no trust verification | offline Linux CLI and browser create, public certificate extraction, and encrypted PKCS#8 matching-key extraction | at most 1 MiB, recognised by content; SHA-1/256/512 MAC; 3DES, RC2 or PBES2 AES-128/192/256 with an HMAC-SHA-1/256/512 PRF; empty password allowed; no MAC, SHA-384, PBMAC1, a key bag over 8 KiB and other layouts refused before the password; browser creation is AES-256 by default, 3DES/SHA-1 for older Windows on request; no plaintext PFX-key export, vault, or trust claim |
| Certificate chain | PKCS#7 certs-only (.p7b/.p7c), DER or PEM `PKCS7` | browser Add, Inspect, Convert (ADR 0089) | n/a | n/a | read only; certificates go on as PEM | version 1, no signers, content or revocation lists, 1–64 distinct certificates; BER refused |
| Certificates with their key | one PEM file (HAProxy, `openssl pkcs12 -nodes` output) | browser Add, Inspect, Convert split it (ADR 0089) | the key part is checked against the certificates | n/a | read only | printable text between blocks allowed; one key; unknown blocks refused; a UTF-8 byte order mark and CRLF accepted on any PEM input |
| RSA/EC private key | old OpenSSL `Proc-Type: 4,ENCRYPTED` PEM (DES-EDE3-CBC, AES-128/192/256-CBC) | browser, with its password (ADR 0089) | after opening | n/a | read only; never written | the standard library's reader; 64 KiB and a 256-byte password |
| EC private key | SEC1 or PKCS#8 after an `EC PARAMETERS` block | browser (ADR 0089) | implemented | n/a | as the key alone | the block must name the key's own curve; explicit parameters refused |
| Java keystore | JKS | deferred | deferred | deferred | deferred | target profile phase, not v0.1 |
| SSH key | OpenSSH and RFC 4716 | deferred | deferred | deferred | deferred | separate lifecycle and threat model |
| OpenPGP key | RFC 9580 | deferred | deferred | deferred | deferred | separate lifecycle and threat model |

## Parsing limits

Inspection summaries remain public-only. The transient PKCS#8 PEM view of ADR 0039
was removed on 22 November 2026 with the page rebuild; a key is downloaded
instead.
CSR import is limited to 64 KiB of encoded input. Public export allows up to
96 KiB of CSR PEM because base64 can expand bounded DER; a PEM larger than the
input cap must not be reimported directly (retain/use its DER representation).

Initial limits are deliberately conservative and become code constants with
tests when parsing begins:

- maximum public-object input per command: 16 MiB;
- maximum private-key input for matching: 64 KiB;
- maximum accepted RSA key size, private or in a certificate or request: 8,192 bits (ADR 0098), for every number of a private key (ADR 0113);
- maximum key bag in a PFX: 8 KiB (ADR 0113);
- maximum names, uses and extensions in one certificate: 4,096, counted before it is read (ADR 0113);
- maximum signature checking for one set of certificates: about two seconds in the pages' engine (ADR 0113);
- maximum decoded PEM blocks: 64 for verification and public exploration bundles; single-certificate inspection accepts exactly one;
- browser Explore collection: at most 8 files, 16 MiB total, 64 distinct certificates, and 1 MiB aggregate subject/issuer text;
- maximum certificates in one chain operation: 64;
- one DER object must consume the complete bounded input;
- duplicate, unrelated, or unknown PEM blocks are reported rather than ignored;
- no parser follows embedded URLs or consults the network;
- file extension never overrides content classification.

Increasing a limit requires an abuse-case test and a reason grounded in a real
interoperability need.

## Algorithm policy

The parser may recognize legacy algorithms to explain an existing object.
Recognition is not permission to generate, sign, or recommend it.

The initial TLS verification policy accepts SHA-2 RSA and RSA-PSS signatures,
SHA-2 ECDSA signatures, and Ed25519. Accepted public keys are RSA with at least
2048 bits and exponent at least 65537, ECDSA P-256/P-384/P-521, and Ed25519.
This is not a FIPS claim. Browser Request certificate generates RSA
2048/3072/4096 (default 3072) or ECDSA P-256/P-384/P-521 with crypto/rand;
the new key is exported only encrypted as PKCS#8, together with its public CSR
in an unencrypted ZIP. Existing supported modern keys may sign a CSR without
being exported. No CLI key-generation or CSR command is claimed.

## Password handling

ADR 0047 adds offline Inspect certificate/key comparison: one public PEM/DER
certificate or public PEM bundle (16 certificates / 768 KiB), one supported
key up to 64 KiB, optional transient existing-key password up to 256 bytes.
RSA/EC/Ed25519 match is not CA trust. A malformed or wrong-password input
returns no comparison. It does not save or export a key.

Linux Certificates accepts the same public collection, including up to 8
related public source files reconstructed by public-only WASM. A valid loose
mismatched key requires explicit acknowledgement. Public bundle export and
separate password-encrypted PKCS#8 key-only export are supported; matched-pair
ZIP refuses mismatch. PFX library custody and plaintext key custody export
remain unsupported. Legacy single-certificate/matched-key images still open.

Passphrases are never accepted as a command-line value, URL parameter, or
ordinary environment variable. Interactive TTY input, protected descriptor/
file input, OS stores, and automation-safe secret providers require a separate
decision and platform tests before encrypted import or export is enabled.
