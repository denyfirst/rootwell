#!/bin/bash
# Runs scripts/fuzz.sh on a small module of its own (ADR 0123): with go itself
# for a target that finds nothing, one that finds something, one that is not
# there and one whose known input fails; and with a stand-in that ends as go
# did on Rootwell's red nights, since nobody can make it do that.
#
#   bash scripts/test-fuzz.sh
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "${tmp}"' EXIT
mkdir -p "${tmp}/m/scripts" "${tmp}/m/p" "${tmp}/bin"
cp "${here}/scripts/fuzz.sh" "${tmp}/m/scripts/"
cd "${tmp}/m"
: >"${tmp}/gitconfig"
export GIT_CONFIG_GLOBAL="${tmp}/gitconfig" GIT_CONFIG_NOSYSTEM=1
git init -q
# What git ignores is shown all the same.
echo 'testdata/' >.gitignore
printf 'module example.test/m\n\n%s\n' "$(grep '^go ' "${here}/go.mod")" >go.mod
cat >p/p_test.go <<'EOS'
package p

import "testing"

func FuzzGood(f *testing.F) {
	f.Add([]byte("a"))
	f.Fuzz(func(*testing.T, []byte) {})
}

func FuzzBad(f *testing.F) {
	f.Add([]byte("a"))
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) != 1 {
			t.Fatal("context deadline exceeded")
		}
	})
}

func FuzzKnown(f *testing.F) {
	f.Add([]byte("a"))
	f.Fuzz(func(t *testing.T, in []byte) { t.Fatal("always") })
}
EOS

failed=0
try() { # $1 pass or fail, $2 what, $3 the target, $4 what it says
	status=pass
	bash scripts/fuzz.sh ./p "$3" 2 >"${tmp}/out" 2>&1 || status=fail
	if [ "${status}" = "$1" ] && grep -qF -- "$4" "${tmp}/out"; then echo "ok    $2"; else
		echo "WRONG: $2"
		sed 's/^/      /' "${tmp}/out"
		failed=1
	fi
	rm -rf p/testdata
}
try pass 'a target that finds nothing' FuzzGood 'execs: '
try fail 'one that finds something, and the input is shown' FuzzBad '[]byte('
try fail 'one that is not there' FuzzMissing 'FuzzMissing tried no input'
try fail 'one that fails on what it knows' FuzzKnown 'FuzzKnown failed, and not by its time limit alone'

# Go's own lines, with one thing changed at a time. The run of the known
# inputs, which has no -fuzz, is answered as known says.
cat >"${tmp}/bin/go" <<'EOS'
#!/bin/bash
case "$*" in *-fuzz=*) cat "${LINES_OF_GO}"; exit 1 ;; esac
exit "${KNOWN}"
EOS
chmod +x "${tmp}/bin/go"
PATH="${tmp}/bin:${PATH}"
export LINES_OF_GO="${tmp}/lines" KNOWN=0
lines() { # $1 how long, $2 why, $3 a line more
	printf '%s\n' 'go: downloading go1.27.5 (linux/amd64)' \
		'fuzz: elapsed: 0s, gathering baseline coverage: 2/2 completed, now fuzzing with 4 workers' \
		'fuzz: elapsed: 2s, execs: 9464324 (0/sec), new interesting: 141 (total: 143)' >"${LINES_OF_GO}"
	[ -z "${3-}" ] || printf '%s\n' "$3" >>"${LINES_OF_GO}"
	printf '%s\n' "--- FAIL: FuzzGood ($1s)" "    $2" FAIL 'exit status 1' \
		"$(printf 'FAIL\texample.test/m/p\t%ss' "$1")" >>"${LINES_OF_GO}"
}
own='Go called its own time limit a failure'
other='and not by its time limit alone'
lines 2.05 'context deadline exceeded'
try pass 'the time was up, and go calls that a failure' FuzzGood "${own}"
KNOWN=1
try fail 'the same, and a known input fails as well' FuzzGood "${other}"
KNOWN=0
lines 1.99 'context deadline exceeded'
try fail 'the time was not up' FuzzGood "${other}"
lines 2.05 'fuzzing process hung or terminated unexpectedly: exit status 2'
try fail 'another reason' FuzzGood "${other}"
lines 2.05 'context deadline exceeded' 'panic: runtime error'
try fail 'one line more than that' FuzzGood "${other}"
lines 2.05 'context deadline exceeded'
sed -i 's/execs: 9464324/execs: 0/' "${LINES_OF_GO}"
try fail 'and nothing was tried' FuzzGood "${other}"

[ "${failed}" -eq 0 ] || exit 1
echo 'A night of fuzzing is red when a target finds something or does not run, and for nothing else.'
