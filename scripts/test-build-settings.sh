#!/bin/bash
# scripts/build.sh takes no Go setting from the machine it runs on, except the
# ones named below, which say where things are kept or fetched from. Two builds
# of the same bytes (test-reproducible-build.sh) show that for the settings
# that change bytes there and then. This shows it for the others too, such as
# the ones that let an unchecked toolchain in (ADR 0122).
#
#   bash scripts/test-build-settings.sh
#
# Every setting `go env` knows is given a value of this test's own, and a
# stand-in for go writes down what build.sh lets through to it. A Go release
# that brings a new setting fails this until somebody has looked at it.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "${tmp}"' EXIT

# Where Go keeps, fetches and asks for things, and what it uses only with cgo,
# which every release build has off. What it fetches is checked against go.sum
# and the checksum database, which are not in this list.
machines='GOBIN GOCACHE GOMODCACHE GOPATH GOTMPDIR GOPROXY GOVCS GOAUTH GOPACKAGESDRIVER
AR CC CXX GCCGO PKG_CONFIG CGO_CFLAGS CGO_CPPFLAGS CGO_CXXFLAGS CGO_FFLAGS CGO_LDFLAGS'
# What go says about itself, and reads from no variable.
says='GOEXE GOGCCFLAGS GOHOSTARCH GOHOSTOS GOMOD GOTELEMETRY GOTELEMETRYDIR GOTOOLDIR GOVERSION'
# What go reads and `go env` does not list here: GOWASM shows for wasm alone.
known=$(go env -json | sed -n 's/^[[:space:]]*"\([A-Z0-9_]*\)":.*/\1/p')
[ "$(grep -c . <<<"${known}")" -gt 30 ] || { echo 'go env listed too few settings' >&2; exit 1; }

mkdir -p "${tmp}/bin" "${tmp}/root/lib/wasm" "${tmp}/calls"
echo '// a runtime' >"${tmp}/root/lib/wasm/wasm_exec.js"
cat >"${tmp}/bin/go" <<'EOS'
#!/bin/bash
n=$(ls "${STUB}/calls" | wc -l)
{ printf 'call %s\n' "$*"; env | grep -E '^(GO|CGO_|AR=|CC=|CXX=|GCCGO=|PKG_CONFIG=)' || true; } >"${STUB}/calls/$(printf '%03d' "${n}")"
[ "$*" != 'env GOROOT' ] || echo "${STUB}/root"
while [ "$#" -gt 0 ]; do [ "$1" != -o ] || echo built >"$2"; shift; done
EOS
chmod +x "${tmp}/bin/go"

(
  for name in ${known} GOWASM; do export "${name}=of-this-machine"; done
  export STUB="${tmp}" PATH="${tmp}/bin:${PATH}"
  bash scripts/build.sh v0.0.0-rc1 "${tmp}/out" >"${tmp}/log" 2>&1
) || { cat "${tmp}/log" >&2; echo 'build.sh did not get through with a stand-in for go' >&2; exit 1; }

failed=0
wrong() { echo "WRONG: $1" >&2; failed=1; }
builds=$(grep -lE '^call build ' "${tmp}"/calls/* | wc -l)
[ "${builds}" = 13 ] || wrong "build.sh made ${builds} programs, not the release's 13, so this looked at less than a release"
for name in ${known} GOWASM; do
  case " ${machines//$'\n'/ } ${says} " in *" ${name} "*) continue ;; esac
  for call in "${tmp}"/calls/*; do
    # Off by the build command itself, for each program that is released.
    [ "${name}" != CGO_ENABLED ] || grep -qE '^call build ' "${call}" || continue
    if grep -qx "${name}=of-this-machine" "${call}"; then
      wrong "build.sh lets the machine's ${name} through to: go $(sed -n '1s/^call //p' "${call}" | cut -c1-60)"
      break
    fi
  done
done
holds() { # setting $1 is what every call has
  for call in "${tmp}"/calls/*; do grep -qx -- "$1" "${call}" || { wrong "not every call of go has $1"; return; }; done
}
holds GOSUMDB=sum.golang.org
holds GOENV=off
holds "GOTOOLCHAIN=go$(sed -n 's/^go //p' go.mod | tr -d '\r')"
[ "${failed}" = 0 ] || exit 1
echo "build.sh takes no Go setting of the machine's that says what is built or whether it is checked ($(grep -c . <<<"${known}") settings, ${builds} programs)."
