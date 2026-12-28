# Rootwell, by denyfirst

Rootwell is a self-hosted place for TLS certificates and their private keys.
It keeps them encrypted, says when one is about to end, and checks what a
website really serves. Its offline tools open and convert certificate, key and
PFX files without uploading them anywhere. Renewing certificates without anyone
signing in comes in a later release.

> Your private root of trust.

**Status:** the first release is `v0.1.0`. No person has audited Rootwell: AI
reviewers read it before the release
([what they found](docs/AUDIT-2026-12-16.md)). Until a specialist has read how
it keeps keys, give it only certificates and keys you can replace.

What works today is in [`docs/STATUS.md`](docs/STATUS.md). Where it is going is
in [`docs/PRODUCT-PLAN.md`](docs/PRODUCT-PLAN.md).

Rootwell is one of three separate Denyfirst products:

- **Porch** measures what a server presents from the outside.
- **Keybash** keeps SSH and RDP access.
- **Rootwell** keeps certificates and keys.

## Principles

- Security first, then correctness, privacy, recoverability, comfort and
  features.
- A feature is done when its success, refusal, malformed-input and abuse
  cases are tested, and each test fails when the feature is deliberately
  broken.
- Private material is never sent to Denyfirst and never committed.
- No home-made cryptography.
- Risky actions are explicit, recoverable and fail closed.

## Try the tools

The `rootwell` command works offline on Windows, macOS and Linux:

```text
go build ./cmd/rootwell
rootwell inspect certificate.pem
rootwell explore bundle.pem
rootwell convert --input certificate.cer --to pem --output certificate.pem
rootwell match --cert certificate.pem --key private-key.pem
rootwell verify server.pem --trust-bundle roots.pem --intermediates intermediates.pem --hostname portal.example.com
```

On Linux it also handles PFX files and private keys. Passwords are always
asked on the terminal, and existing files are never overwritten.

```text
rootwell pfx-create --cert server.crt --key server-key.pem --chain intermediates.pem --output ./private/server.p12
rootwell pfx-inspect --input ./private/server.p12
rootwell pfx-extract-cert --input ./private/server.p12 --sha256 AA:BB:... --to pem --output server.pem
rootwell pfx-extract-key --input ./private/server.p12 --sha256 AA:BB:... --output ./private/server-key.pem
```

`rootwell-probe` is built separately. It checks one live TLS endpoint, at an
IP and port you name, against a root you pin:

```text
rootwell-probe --hostname portal.example.com --connect-ip 192.0.2.10 --port 443 \
  --trust-bundle roots.pem --root-sha256 <fingerprint> --expected-leaf server.crt
```

The contracts for these commands:

- [inspect JSON](docs/INSPECT-JSON.md)
- [match](docs/MATCH.md)
- [verify](docs/VERIFY-TLS.md)
- [formats](docs/FORMAT-MATRIX.md)

## Run it on a server

One block of lines on a Linux server downloads a release, checks its
signature, and runs the checked `install.sh`. That script installs Docker if
it is missing, makes the vault, starts the image the compose file names by
digest, and prints how to open it. The same lines with a newer version
upgrade it. Install, upgrade, going back and removal are in
[`docs/install.md`](docs/install.md).

## Run the web service for development

`rootwelld` runs on Linux, or in its container. `init` and `serve` take a
data directory and an instance key file, which must sit outside the data
directory.

```sh
GOOS=js GOARCH=wasm go build -trimpath -o web/workbench/rootwell.wasm ./cmd/rootwell-browser
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" web/workbench/wasm_exec.js
install -d -m 0700 "$HOME/rootwell-key"
go run ./cmd/rootwelld init "$HOME/rootwell-data" "$HOME/rootwell-key/instance.key"
go run ./cmd/rootwelld serve "$HOME/rootwell-data" "$HOME/rootwell-key/instance.key" web/workbench
```

1. `init` shows the instance key's recovery code. Type `SAVED` once you have
   kept it. Keep the code away from the host and from backups: losing both the
   key file and the code loses every saved certificate and key. `init` then
   prints a setup link, which works once, for 24 hours.
2. `serve` makes Rootwell's own certificate authority on its first start, and
   prints its SHA-256 fingerprint at every start. Until your browser
   trusts that authority it warns, although the connection is encrypted. Trust it
   once, after checking the fingerprint
   ([how](docs/RECOVERY.md#without-ssh-to-the-server)).
3. Open the setup link on the same machine. Choose a name and a password,
   add Rootwell to an authenticator app on your phone, and save the ten
   recovery codes.
4. From then on, sign in with the name, the password and a code from the
   phone. A passkey added on the Account page can stand in for the code
   ([recovery](docs/RECOVERY.md#passkeys)).

The menu has eight pages: **Certificates** (the home page), **Website
check**, **Inspect**, **Convert**, **Request**, **Alerts**, **Account** and
**Installation**. Inspect, Convert and Request work on files only inside the
browser ([the pages](web/workbench/README.md)).

The service speaks only HTTPS, with TLS 1.3, on port 4180 of this host's
loopback addresses. To reach it from another machine on the LAN or a VPN,
add the name or address with `rootwelld serving-names`, and start `serve`
with `--listen <address>`
([how](docs/RECOVERY.md#reach-rootwell-from-another-machine)). Or choose a
certificate your browsers trust already, on the Installation page. A lost phone
or password, a lost key file, backups and a new instance key are covered in
[recovery](docs/RECOVERY.md): a backup is downloaded from the Installation
page while Rootwell runs, never carries the instance key, and is put back
with `rootwelld restore`. A Docker profile is in
[container recovery](docs/CONTAINER-RECOVERY.md). Releases will be made and
checked as Porch's are: [releasing](docs/releasing.md) and
[verify](docs/verify.md).

## Documents

- [Engineering workflow](docs/ENGINEERING.md)
- [Security invariants](docs/SECURITY-INVARIANTS.md)
- Threat models:
  - [the pages](docs/THREAT-MODEL.md)
  - [custody](docs/CERTIFICATE-CUSTODY-THREAT-MODEL.md)
  - [ACME](docs/ACME-THREAT-MODEL.md)
  - [website check](docs/WEBSITE-CHECK-THREAT-MODEL.md)
- [Architecture decisions](docs/adr/)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Licence

AGPL-3.0, as Porch and Keybash. See [`LICENSE`](LICENSE). The Schibsted
Grotesk typeface the pages use is under the SIL Open Font License 1.1. The
public roots in `deploy/ca-certificates.crt` are Mozilla's list from the CCADB,
under the [Community Data License Agreement, Permissive, 2.0](docs/third-party/ccadb-LICENSE.txt).
