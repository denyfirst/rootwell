#!/bin/sh
# Checks the order install.sh gives releases, with its own definitions taken
# from the file: a candidate comes before its release, rc10 after rc9, and
# nothing outside the release form is placed before anything. install.sh
# refuses an older release on a vault a newer one has opened, so this order
# is what keeps a server from going back by accident (review of 16 December
# 2026).
#
#   sh scripts/test-install-versions.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
definitions=$(mktemp)
trap 'rm -f "${definitions}"' EXIT

awk '/^release_pattern=/ { print }
	$0 ~ /^is_release\(\)/ || $0 ~ /^rank\(\)/ || $0 ~ /^older\(\)/ { inside = 1 }
	inside { print }
	inside && /^}/ { inside = 0 }' "${here}/install.sh" >"${definitions}"
for name in 'release_pattern=' 'is_release()' 'rank()' 'older()'; do
	grep -q "^${name}" "${definitions}" || {
		echo "install.sh no longer defines ${name}" >&2
		exit 1
	}
done
# shellcheck disable=SC1090 # install.sh's own definitions, read above
. "${definitions}"

failed=0
before() {
	if older "$1" "$2"; then echo "ok    $1 comes before $2"; else
		echo "WRONG: $1 should come before $2"
		failed=1
	fi
}
not_before() {
	if older "$1" "$2"; then
		echo "WRONG: $1 should not come before $2"
		failed=1
	else echo "ok    $1 does not come before $2"; fi
}
before v0.1.0-rc5 v0.1.0
not_before v0.1.0 v0.1.0-rc5
before v0.1.0-rc9 v0.1.0-rc10
not_before v0.1.0-rc10 v0.1.0-rc9
before v0.1.0 v0.1.1-rc1
not_before v0.2.0-rc1 v0.1.9
before v0.9.9 v0.10.0
not_before v1.0.0 v0.99.99
not_before v0.1.0 v0.1.0
not_before v0.1.0-rc2 v0.1.0-rc2
not_before v0.1.0-beta1 v0.1.0
not_before v0.1 v0.1.0

release() { is_release "$1"; }
for good in v0.1.0 v10.20.30 v0.1.0-rc1 v1.2.3-rc12; do
	if release "${good}"; then echo "ok    ${good} is a release"; else
		echo "WRONG: ${good} is refused"
		failed=1
	fi
done
for bad in 0.1.0 v0.1 v0.1.0-beta v0.1.0-rc v0.1.0-rc1x 'v0.1.0 ' v0.1.0-RC1 'v0.1.0;id' '' \
	"$(printf 'v0.1.0\nv0.1.0')" "$(printf 'v0.1.0\n;id')"; do
	if release "${bad}"; then
		echo "WRONG: '${bad}' is taken for a release"
		failed=1
	else echo "ok    '${bad}' is not a release"; fi
done

[ "${failed}" -eq 0 ] || {
	echo 'install.sh orders releases wrongly' >&2
	exit 1
}
echo 'install.sh places every release in order.'
