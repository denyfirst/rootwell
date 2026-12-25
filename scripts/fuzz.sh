#!/bin/bash
# Fuzzes one target, and says whether it found something (ADR 0123).
#
#   bash scripts/fuzz.sh <package> <target> <seconds>
#
# How go test ends is not enough to go by, on either side:
#
#   - it passes when no target of that package has the name, having tried
#     nothing. So a pass has to say how many inputs were tried;
#   - it fails now and then because its own time was up: it compares two errors
#     that say the same and are not the same (internal/fuzz/fuzz.go, still so in
#     Go 1.27.5). Twelve of Rootwell's 18 red nights were that. It is let
#     through only when go printed nothing beside those very lines, the whole
#     time was used, and the target passes its known inputs once more.
set -euo pipefail
cd "$(dirname "$0")/.."
package=$1 target=$2 seconds=$3
out=$(mktemp)
trap 'rm -f -- "${out}"' EXIT

status=0
go test "${package}" -run='^$' -fuzz="^${target}\$" -fuzztime="${seconds}s" 2>&1 | tee "${out}" || status=$?

# Go keeps an input that failed. No third-party upload action runs here, so the
# log is where it can be read; it belongs in the repository, with the fix.
found=$(git ls-files --others -- "${package}/testdata/fuzz")
if [ -n "${found}" ] || grep -q 'Failing input written to ' "${out}"; then
	echo "::error::${target} found a failing input."
	while IFS= read -r input; do
		[ -n "${input}" ] || continue
		echo "== ${input}"
		head -c 65536 -- "${input}"
		echo
	done <<<"${found}"
	exit 1
fi

tried() { grep -qE '^fuzz: elapsed: .* execs: [1-9]' "${out}"; }
if [ "${status}" -eq 0 ]; then
	if tried; then exit 0; fi
	echo "::error::${target} tried no input. Is it in ${package}?"
	exit 1
fi

ended=$(grep -vE '^(fuzz: elapsed: |go: downloading )' "${out}")
took=$(sed -nE "s/^--- FAIL: ${target} \(([0-9]+)\.[0-9]+s\)\$/\1/p" <<<"${ended}")
if tried && [ "${took:-0}" -ge "${seconds}" ] && [ "$(sed -E 's/ \([0-9.]+s\)$//; s/^FAIL\t.*/FAIL/' <<<"${ended}")" = "--- FAIL: ${target}
    context deadline exceeded
FAIL
exit status 1
FAIL" ] && go test "${package}" -run="^${target}\$" -count=1; then
	echo "::warning::${target} found nothing. Go called its own time limit a failure."
	exit 0
fi
echo "::error::${target} failed, and not by its time limit alone. Read the lines above."
exit 1
