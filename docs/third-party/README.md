# What Rootwell is built from

Rootwell's own code is free software under the GNU Affero General Public License,
version 3 ([`LICENSE`](../../LICENSE)). Its source is at
https://github.com/denyfirst/rootwell, each release under its tag. This is what
comes with it, under which licence, and that licence's text:

| What | Licence | Text |
|---|---|---|
| Go, its runtime and standard library | BSD-3-Clause | [go-LICENSE.txt](go-LICENSE.txt) |
| golang.org/x/crypto | BSD-3-Clause | [golang-x-crypto-LICENSE.txt](golang-x-crypto-LICENSE.txt) |
| golang.org/x/net | BSD-3-Clause | [golang-x-net-LICENSE.txt](golang-x-net-LICENSE.txt) |
| golang.org/x/sys | BSD-3-Clause | [golang-x-sys-LICENSE.txt](golang-x-sys-LICENSE.txt) |
| golang.org/x/term | BSD-3-Clause | [golang-x-term-LICENSE.txt](golang-x-term-LICENSE.txt) |
| go.etcd.io/bbolt | MIT | [bbolt-LICENSE.txt](bbolt-LICENSE.txt) |
| github.com/youmark/pkcs8 | MIT | [youmark-pkcs8-LICENSE.txt](youmark-pkcs8-LICENSE.txt) |
| software.sslmate.com/src/go-pkcs12 | BSD-3-Clause | [go-pkcs12-LICENSE.txt](go-pkcs12-LICENSE.txt) |
| QR Code generator, by Project Nayuki, whose steps internal/qrcode follows | MIT | [nayuki-qrcodegen-LICENSE.txt](nayuki-qrcodegen-LICENSE.txt) |
| Schibsted Grotesk, the typeface of the pages | OFL-1.1 | [schibsted-grotesk-LICENSE.txt](schibsted-grotesk-LICENSE.txt) |
| SecLists, its list of common passwords | MIT | [seclists-LICENSE.txt](seclists-LICENSE.txt) |
| CCADB, Mozilla's list of public roots | CDLA-Permissive-2.0 | [ccadb-LICENSE.txt](ccadb-LICENSE.txt) |

Each program of a release carries all of these texts and Rootwell's own, whichever
of the parts it uses. `rootwell licences`, `rootwelld licences`,
`rootwell-probe --licences` and `rootwell-deliver --licences` print them. Where Rootwell runs in its container:

```sh
cd /etc/rootwell && sudo docker compose exec rootwell /rootwelld licences
```

`licences_test.go` holds this table to what the programs are built from, and the
text of each Go module to the one its version came with. So a new dependency, or a
licence that changes with a version, fails until a person has read it.
