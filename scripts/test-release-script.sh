#!/bin/sh
# Runs scripts/release.ps1 in a throwaway repository, with throwaway keys and
# a stand-in for gh, and checks what it runs and what it refuses before it
# signs (re-review of 18 December 2026):
#
#   - it checks the tag with the tag's own check, and runs nothing the
#     default branch holds, not even a copy of the check that would pass;
#   - a file changed or added in the checkout stops it before anything runs,
#     and one added while it runs stops it before the rebuild;
#   - a draft that matches is rebuilt, compared and signed for Rootwell
#     releases, and the signature verifies.
#
#   sh scripts/test-release-script.sh
#
# The last two need Windows, the machine a release is signed on: release.ps1
# reads git's bytes through cmd there. Elsewhere they are skipped, and say
# so. Git runs with no global or system configuration, so no key or setting
# of the machine's own is used; every key is made here and removed after.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
windows=no
if command -v cygpath >/dev/null 2>&1; then
	windows=yes
	# Git for Windows takes C:/ paths, and rewrites rev:path arguments
	# unless told not to.
	tmp=$(cygpath -m "${tmp}")
	MSYS_NO_PATHCONV=1
	export MSYS_NO_PATHCONV
fi
: >"${tmp}/gitconfig"
GIT_CONFIG_GLOBAL="${tmp}/gitconfig" GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL GIT_CONFIG_NOSYSTEM
tag=v9.9.9
namespace=rootwell-release@denyfirst.dev

for k in maintainer release; do ssh-keygen -q -t ed25519 -N '' -C "${k}" -f "${tmp}/${k}"; done

# The release: the tag's own scripts, a stand-in build, and the keys it is
# checked and signed against.
origin="${tmp}/origin.git"
repo="${tmp}/repo"
git init -q --bare "${origin}"
git init -q "${repo}"
cd "${repo}"
git config user.name Maintainer
git config user.email maintainer@example.invalid
git config commit.gpgsign false
git config gpg.format ssh
git checkout -q -b main
mkdir scripts .github
cp "${here}/scripts/release.ps1" "${here}/scripts/check-release-tag.sh" \
	"${here}/scripts/check-release-list.sh" scripts/
cat >scripts/build.sh <<'EOF'
#!/bin/bash
# A stand-in for the release build: the files a release lists, made from
# the tag the same way every time.
set -eu
tag=$1 out=$2
mkdir -p "${out}"
for name in install.sh docker-compose.yml "rootwell-image_${tag}.tar" \
	"rootwelld_${tag}_linux_amd64" "rootwelld_${tag}_linux_arm64"; do
	printf '%s of %s\n' "${name}" "${tag}" >"${out}/${name}"
done
EOF
printf 'maintainer@example.invalid namespaces="git" %s\n' "$(cut -d' ' -f1,2 "${tmp}/maintainer.pub")" >.github/commit-signers
printf 'releases@denyfirst.dev namespaces="%s" %s\n' "${namespace}" "$(cut -d' ' -f1,2 "${tmp}/release.pub")" >.allowed_signers
printf '/dist/\n/dist-local/\n' >.gitignore
git add scripts .github .allowed_signers .gitignore
git commit -q -m 'the release'
git -c user.signingkey="${tmp}/maintainer" tag -s -m "${tag}" "${tag}"

# The default branch moves on, with a copy of the check that passes the tag
# as the tag's does and leaves a mark when it runs.
{
	head -n 1 scripts/check-release-tag.sh
	printf ': >"%s"\n' "${tmp}/main-ran"
	tail -n +2 scripts/check-release-tag.sh
} >"${tmp}/check"
cp "${tmp}/check" scripts/check-release-tag.sh
git add scripts/check-release-tag.sh
git commit -q -m 'the default branch moves on'
git remote add origin "${origin}"
git push -q origin main "refs/tags/${tag}"
git checkout -q --detach "${tag}"

# The draft the release workflow would leave: the build's files, its record
# and its list.
draft="${tmp}/draft"
bash scripts/build.sh "${tag}" "${draft}"
{
	printf 'commit %s\n' "$(git rev-parse "${tag}^{commit}")"
	printf 'tag %s\n' "${tag}"
	printf 'buildscript %s\n' "$(git show "${tag}:scripts/build.sh" | sha256sum | cut -c1-64)"
} >"${draft}/BUILD"
(cd "${draft}" && sha256sum --text -- * | LC_ALL=C sort -k2) >"${tmp}/SHA256SUMS"
mv "${tmp}/SHA256SUMS" "${draft}/SHA256SUMS"

# Stands in for gh. A release download gives the draft, or nothing; with
# GH_STUB=dirty it also adds a file to the checkout, as anything running
# beside the script could.
cat >"${tmp}/gh-stub.sh" <<'EOF'
case "$1 $2" in
'release download') ;;
'release view') exit 1 ;;
*) exit 2 ;;
esac
[ "${GH_STUB}" != none ] || exit 1
dir=
while [ "$#" -gt 0 ]; do
	[ "$1" = --dir ] && dir=$2
	shift
done
if command -v cygpath >/dev/null 2>&1; then dir=$(cygpath -u "${dir}"); fi
mkdir -p "${dir}" && cp "${GH_DRAFT}"/* "${dir}/"
[ "${GH_STUB}" != dirty ] || : >"${GH_DIRTY}"
EOF
mkdir "${tmp}/bin"
if [ "${windows}" = yes ]; then
	printf '@"%s" "%s" %%*\r\n@exit /b %%ERRORLEVEL%%\r\n' "$(cygpath -w "$(command -v sh)")" \
		"${tmp}/gh-stub.sh" >"${tmp}/bin/gh.cmd"
	stubs=$(cygpath -u "${tmp}/bin")
else
	printf '#!/bin/sh\nexec sh "%s" "$@"\n' "${tmp}/gh-stub.sh" >"${tmp}/bin/gh"
	chmod +x "${tmp}/bin/gh"
	stubs="${tmp}/bin"
fi

run() { # $1 the stand-in's mode; the output goes to ${tmp}/out
	rm -f "${tmp}/main-ran"
	status=0
	if [ "${windows}" = yes ]; then
		PATH="${stubs}:${PATH}" GH_STUB="$1" GH_DRAFT="${draft}" GH_DIRTY="${repo}/stray.go" \
			powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$(cygpath -w scripts/release.ps1)" \
			-Tag "${tag}" -SigningKey "$(cygpath -w "${tmp}/release")" >"${tmp}/out" 2>&1 || status=$?
	else
		PATH="${stubs}:${PATH}" GH_STUB="$1" GH_DRAFT="${draft}" GH_DIRTY="${repo}/stray.go" \
			pwsh -NoProfile -File scripts/release.ps1 -Tag "${tag}" -SigningKey "${tmp}/release" \
			>"${tmp}/out" 2>&1 || status=$?
	fi
}
failed=0
wrong() {
	echo "WRONG: $1"
	sed 's/^/      /' "${tmp}/out"
	failed=1
}
has() { grep -qF -- "$1" "${tmp}/out"; }
ran_main() { [ -e "${tmp}/main-ran" ]; }
signature="${repo}/dist/${tag}/SHA256SUMS.sig"

# The mark is real: the default branch's copy passes the tag and leaves it.
sh "${tmp}/check" "${tag}" refs/remotes/origin/main >"${tmp}/out" 2>&1 || wrong "the default branch's copy did not pass the tag"
ran_main || wrong "the default branch's copy left no mark"
git fetch -q origin main

: >stray.go
run none
if [ "${status}" = 0 ] || ! has 'has changes before anything runs' || ! has 'stray.go' || has 'Checking the tag'; then
	wrong 'a file added to the checkout did not stop it before anything ran'
else
	echo 'ok    a file added to the checkout stops it before anything runs'
fi
rm stray.go

printf '# changed\n' >>.gitignore
run none
if [ "${status}" = 0 ] || ! has 'has changes before anything runs' || has 'Checking the tag'; then
	wrong 'a changed file did not stop it before anything ran'
else
	echo 'ok    a changed file stops it before anything runs'
fi
git checkout -q -- .gitignore

run none
if [ "${status}" = 0 ] || ! has "release tag ${tag}: annotated, named ${tag}" || ! has "No release found for ${tag}"; then
	wrong "the tag's own check did not run, or the missing draft did not stop it"
elif ran_main; then
	wrong "it ran the default branch's copy of the check"
else
	echo "ok    the tag's own check runs, and nothing of the default branch's"
fi

if [ "${windows}" = no ]; then
	echo 'skip  the rebuild and the signature: release.ps1 reads git through cmd, which this machine lacks'
else
	run dirty
	if [ "${status}" = 0 ] || ! has 'has changes after the checks, before the rebuild' || ! has 'stray.go' ||
		has 'Rebuilding locally' || [ -e "${signature}" ]; then
		wrong 'a file added while it ran did not stop it before the rebuild'
	elif ran_main; then
		wrong "it ran the default branch's copy of the check"
	else
		echo 'ok    a file added while it runs stops it before the rebuild, and nothing is signed'
	fi
	rm -f stray.go

	run draft
	if [ "${status}" != 0 ] || ! has '5 identical, 0 different' || ! has 'Signed.' || [ ! -f "${signature}" ]; then
		wrong 'a draft that matches was not rebuilt, compared and signed'
	elif ! ssh-keygen -Y verify -f .allowed_signers -I releases@denyfirst.dev -n "${namespace}" \
		-s "${signature}" <"${repo}/dist/${tag}/SHA256SUMS" >"${tmp}/out" 2>&1; then
		wrong 'the signature does not verify for Rootwell releases'
	elif ran_main; then
		wrong "it ran the default branch's copy of the check"
	else
		echo 'ok    a draft that matches is rebuilt, compared and signed, and the signature verifies'
	fi
fi

[ "${failed}" -eq 0 ] || {
	echo 'release.ps1 did something wrong' >&2
	exit 1
}
echo "release.ps1 ran only the tag's own files and refused what it must."
