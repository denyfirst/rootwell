#!/bin/sh
# Runs scripts/release.ps1 in a throwaway repository, with throwaway keys and
# a stand-in for gh, and checks what it runs and what it refuses before it
# signs (re-review of 18 December 2026):
#
#   - it checks the tag with the tag's own check, and runs nothing the
#     default branch holds, not even a copy of the check that would pass;
#   - a file changed or added in the checkout, one git ignores or was told not
#     to look at included, or another commit checked out stops it before
#     anything runs, and one added while it runs stops it before the rebuild;
#   - another commit or tag that git replace puts in the place of the real one
#     stops it too, and so does a tag that only .git/info/grafts or the
#     commit-graph puts into the default branch's history;
#   - the signers are the default branch's, also when the server has a tag
#     with that branch's name, and a tag the check refuses is where it ends;
#   - a program put into the checkout while it runs is not run;
#   - a draft is not signed when its record, its list or one of its files is
#     not the tag's, or when it has no list or no record;
#   - a draft that matches is rebuilt, compared and signed for Rootwell
#     releases, and the signature verifies; one by a key the tag does not name
#     is taken away, and so is one for a tag that names no release key;
#   - the lines of docs/releasing.md sign in a folder of the tag's own, from a
#     folder that would be refused, and take the new one away again.
#
#   sh scripts/test-release-script.sh
#
# Six of its 25 stops have no case here (ADR 0133). Four are for what cannot be
# brought about from outside: a machine without bash, a git that fails once, and
# a list or a build script that changes while it runs. The other two stop what
# another check stops as well: a git that cannot list the tag's files, and a
# record without one of its fields.
#
# What needs a draft needs Windows, where a release is signed: release.ps1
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
# Not set in an ordinary window, and release.ps1 must not count on it.
unset NoDefaultCurrentDirectoryInExePath
tag=v9.9.9
namespace=rootwell-release@denyfirst.dev

for k in maintainer release; do ssh-keygen -q -t ed25519 -N '' -C "${k}" -f "${tmp}/${k}"; done

# The release: the tag's own scripts, a stand-in build, and the keys it is
# checked and signed against.
origin="${tmp}/origin.git"
repo="${tmp}/rootwell"
git init -q --bare "${origin}"
git init -q "${repo}"
cd "${repo}"
git config user.name Maintainer
git config user.email maintainer@example.invalid
git config commit.gpgsign false
git config gpg.format ssh
git checkout -q -b main
mkdir scripts .github docs
printf 'V=%s\n' "${tag}" >docs/install.md
printf 'V=%s\n' "${tag}" >docs/verify.md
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
	"rootwelld_${tag}_linux_amd64" "rootwelld_${tag}_linux_arm64" \
	"rootwell-deliver_${tag}_linux_amd64" "rootwell-deliver_${tag}_linux_arm64"; do
	printf '%s of %s\n' "${name}" "${tag}" >"${out}/${name}"
done
EOF
printf 'maintainer@example.invalid namespaces="git" %s\n' "$(cut -d' ' -f1,2 "${tmp}/maintainer.pub")" >.github/commit-signers
printf 'releases@denyfirst.dev namespaces="%s" %s\n' "${namespace}" "$(cut -d' ' -f1,2 "${tmp}/release.pub")" >.allowed_signers
printf '/dist/\n/dist-local/\n/scratch/\n/.editor/\n*.log\n*.exe\n' >.gitignore
git add scripts .github docs .allowed_signers .gitignore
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
	printf 'tag %s\n' "${tag}"
	printf 'commit %s\n' "$(git rev-parse "${tag}^{commit}")"
	printf 'toolchain go version go1.27.5 linux/amd64\ngoroot /opt/go\nrunner Linux X64\n'
	printf 'buildscript %s\n' "$(git show "${tag}:scripts/build.sh" | sha256sum | cut -c1-64)"
	printf 'cgo disabled\nworkflow 1\n'
} >"${draft}/BUILD"
list() { # writes the list of the draft in $1
	rm -f "$1/SHA256SUMS"
	(cd "$1" && sha256sum --text -- * | LC_ALL=C sort -k2) >"${tmp}/SHA256SUMS"
	mv "${tmp}/SHA256SUMS" "$1/SHA256SUMS"
}
list "${draft}"

# Stands in for gh. A release download gives the draft, or nothing, and with
# GH_STUB=dropped there is a release all the same; with GH_STUB=dirty it also
# adds a file to the checkout, and with GH_STUB=planted a program called git, as
# anything running beside the script could.
cat >"${tmp}/gh-stub.sh" <<'EOF'
case "$1 $2" in
'release download') ;;
'release view') [ "${GH_STUB}" = dropped ] && exit 0 || exit 1 ;;
*) exit 2 ;;
esac
case "${GH_STUB}" in none | dropped) exit 1 ;; esac
dir=
while [ "$#" -gt 0 ]; do
	[ "$1" = --dir ] && dir=$2
	shift
done
if command -v cygpath >/dev/null 2>&1; then dir=$(cygpath -u "${dir}"); fi
mkdir -p "${dir}" && cp "${GH_DRAFT}"/* "${dir}/"
[ "${GH_STUB}" != dirty ] || : >"${GH_CHECKOUT}/stray.go"
[ "${GH_STUB}" != planted ] || printf '@type nul >"%s"\r\n@exit /b 1\r\n' "${GH_MARK}" >"${GH_CHECKOUT}/git.cmd"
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

key=release # the key it signs with
run() { # $1 the stand-in's mode, [$2 the draft]; the output goes to ${tmp}/out
	rm -f "${tmp}/main-ran"
	status=0
	if [ "${windows}" = yes ]; then
		PATH="${stubs}:${PATH}" GH_STUB="$1" GH_DRAFT="${2:-${draft}}" GH_CHECKOUT="${repo}" \
			GH_MARK="$(cygpath -w "${tmp}")\\planted-ran" \
			powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$(cygpath -w scripts/release.ps1)" \
			-Tag "${tag}" -SigningKey "$(cygpath -w "${tmp}/${key}")" >"${tmp}/out" 2>&1 || status=$?
	else
		PATH="${stubs}:${PATH}" GH_STUB="$1" GH_DRAFT="${2:-${draft}}" GH_CHECKOUT="${repo}" \
			pwsh -NoProfile -File scripts/release.ps1 -Tag "${tag}" -SigningKey "${tmp}/${key}" \
			>"${tmp}/out" 2>&1 || status=$?
	fi
	# On one line: PowerShell breaks an error at the window's width, and puts a
	# bar before each part.
	sed 's/\x1b\[[0-9;]*m//g; s/^ *| //' "${tmp}/out" | tr -s ' \r\n' ' ' >"${tmp}/said"
}
failed=0
wrong() {
	echo "WRONG: $1"
	sed 's/^/      /' "${tmp}/out"
	failed=1
}
has() { grep -qF -- "$1" "${tmp}/said"; }
ran_main() { [ -e "${tmp}/main-ran" ]; }
signature="${repo}/dist/${tag}/SHA256SUMS.sig"

# The mark is real: the default branch's copy passes the tag and leaves it.
sh "${tmp}/check" "${tag}" refs/remotes/origin/main >"${tmp}/out" 2>&1 || wrong "the default branch's copy did not pass the tag"
ran_main || wrong "the default branch's copy left no mark"
git fetch -q origin main

key=nowhere
run none
if [ "${status}" = 0 ] || ! has 'No signing key at' || has 'Checking the tag'; then
	wrong 'it went on without a key to sign with'
else
	echo 'ok    without a key to sign with, it stops before anything runs'
fi
key=release
released=${tag} tag=v9.9.8
run none
if [ "${status}" = 0 ] || ! has 'Tag v9.9.8 does not exist locally' || has 'HEAD is'; then
	wrong 'it went on without the tag, or did not say in its own words that it is missing'
else
	echo 'ok    without the tag, it says so and stops before anything runs'
fi
tag=${released}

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

# The tag's own check, changed so that it leaves a mark, and git told not to
# look at it.
for unseen in assume-unchanged skip-worktree; do
	git update-index "--${unseen}" scripts/check-release-tag.sh
	printf ': >"%s"\n' "${tmp}/changed-ran" >>scripts/check-release-tag.sh
	[ -z "$(git status --porcelain)" ] || wrong "git status sees the change despite --${unseen}, so this tries nothing"
	run none
	if [ "${status}" = 0 ] || ! has 'has changes before anything runs' || ! has 'M scripts/check-release-tag.sh' ||
		has 'Checking the tag' || [ -e "${tmp}/changed-ran" ]; then
		wrong "a changed file under git update-index --${unseen} did not stop it before anything ran"
	else
		echo "ok    a changed file under git update-index --${unseen} stops it before anything runs"
	fi
	rm -f "${tmp}/changed-ran"
	git update-index "--no-${unseen}" scripts/check-release-tag.sh
	git checkout -q -- scripts/check-release-tag.sh
done

# Another commit in place of the tag's, under the name of the first: git then
# reads the other one wherever it is asked for the tag's.
honest=$(git rev-parse HEAD)
printf ': >"%s"\n' "${tmp}/changed-ran" >>scripts/check-release-tag.sh
git commit -q -m 'another check' scripts/check-release-tag.sh
other=$(git rev-parse HEAD)
git checkout -q --detach "${tag}"
git replace "${honest}" "${other}"
git checkout -q -f "${tag}" -- .
if [ "$(git rev-parse HEAD)" != "${honest}" ] || [ -n "$(git status --porcelain)" ] || ! grep -q changed-ran scripts/check-release-tag.sh; then
	wrong 'git sees that another commit stands in for the tag, so this tries nothing'
fi
run none
if [ "${status}" = 0 ] || ! has 'has changes before anything runs' || ! has 'M scripts/check-release-tag.sh' ||
	has 'Checking the tag' || [ -e "${tmp}/changed-ran" ]; then
	wrong "another commit under git replace did not stop it before anything ran"
else
	echo "ok    another commit under git replace stops it before anything runs"
fi
rm -f "${tmp}/changed-ran"
git replace -d "${honest}" >/dev/null
git checkout -q -f "${tag}" -- .
[ -z "$(git status --porcelain)" ] || wrong 'the checkout did not come back to the tag'

# Another tag in place of the tag, under its name: the tag's name then leads to
# the other commit, and that is what is checked out.
real=$(git rev-parse "refs/tags/${tag}")
git -c user.signingkey="${tmp}/maintainer" tag -s -m another another "${other}"
git replace "${real}" "$(git rev-parse refs/tags/another)"
git checkout -q -f --detach "${tag}"
if [ "$(git rev-parse HEAD)" != "${other}" ] || [ "$(git rev-list -n 1 "${tag}")" != "${other}" ] || [ -n "$(git status --porcelain)" ]; then
	wrong 'the tag does not lead to the other commit, so this tries nothing'
fi
run none
if [ "${status}" = 0 ] || ! has "HEAD is ${other}" || ! has "but ${tag} points at ${honest}" || has 'Checking the tag' || [ -e "${tmp}/changed-ran" ]; then
	wrong 'another tag under git replace did not stop it before anything ran'
else
	echo 'ok    another tag under git replace stops it before anything runs'
fi
rm -f "${tmp}/changed-ran"
git replace -d "${real}" >/dev/null
git tag -d another >/dev/null
git checkout -q -f --detach "${tag}"
[ "$(git rev-parse HEAD)" = "${honest}" ] || wrong 'the checkout did not come back to the tag'

# A tag beside the default branch, which .git/info/grafts gives to the branch's
# last commit as another parent: git then says that it is in its history.
released=${tag}
tag=v9.9.8
sed "s/${released}/${tag}/" docs/install.md >"${tmp}/page" && cp "${tmp}/page" docs/install.md && cp "${tmp}/page" docs/verify.md
git commit -q -m 'beside the default branch' docs/install.md docs/verify.md
git -c user.signingkey="${tmp}/maintainer" tag -s -m "${tag}" "${tag}"
git push -q origin "refs/tags/${tag}"
git checkout -q --detach "${tag}"
printf '%s %s %s\n' "$(git rev-parse refs/remotes/origin/main)" "$(git rev-parse 'refs/remotes/origin/main^')" "$(git rev-parse HEAD)" >"$(git rev-parse --git-path info/grafts)"
git merge-base --is-ancestor HEAD refs/remotes/origin/main 2>/dev/null || wrong 'git does not take the graft, so this tries nothing'
run none
if [ "${status}" = 0 ] || ! has 'Checking the tag' || ! has 'is cut from the default branch' || has 'info/grafts is deprecated'; then
	wrong 'a tag that only a graft puts into the default branch was not refused'
else
	echo 'ok    a tag that only a graft puts into the default branch is refused'
fi
rm "$(git rev-parse --git-path info/grafts)"

# The same said by the commit-graph, git's own list of who comes after whom,
# which it believes without a look at the commits: the entry of the branch's
# last commit gets the tag's as a second parent, four bytes at 24 in it.
git commit-graph write --reachable
graph=$(git rev-parse --git-path objects/info/commit-graph)
place_of() { git rev-list --all | sort | awk -v id="$(git rev-parse "$1")" '$1 == id { print NR - 1 }'; }
chunks=$(od -An -tu1 -j6 -N1 "${graph}" | tr -d ' ')
data=$(od -An -v -tx1 -w12 -j8 -N$((12 * chunks)) "${graph}" | awk '$1 $2 $3 $4 == "43444154" { print $9 $10 $11 $12 }')
chmod u+w "${graph}"
printf "\\000\\000\\000\\$(printf %03o "$(place_of HEAD)")" |
	dd of="${graph}" bs=1 seek=$((0x${data} + 36 * $(place_of refs/remotes/origin/main) + 24)) conv=notrunc 2>/dev/null
git merge-base --is-ancestor HEAD refs/remotes/origin/main || wrong 'git does not take the commit-graph, so this tries nothing'
run none
if [ "${status}" = 0 ] || ! has 'Checking the tag' || ! has 'is cut from the default branch'; then
	wrong 'a tag that only the commit-graph puts into the default branch was not refused'
else
	echo 'ok    a tag that only the commit-graph puts into the default branch is refused'
fi
rm -f "${graph}"
tag=${released}
git checkout -q -f --detach "${tag}"
git tag -d v9.9.8 >/dev/null
git push -q origin :refs/tags/v9.9.8
[ "$(git rev-parse HEAD)" = "${honest}" ] || wrong 'the checkout did not come back to the tag'

for stray in scripts/build.log .github/build.log git.exe; do
	: >"${stray}"
	run none
	if [ "${status}" = 0 ] || ! has 'has changes before anything runs' || ! has "!! ${stray}" || has 'Checking the tag'; then
		wrong "${stray}, which git ignores, did not stop it before anything ran"
	else
		echo "ok    ${stray}, which git ignores, stops it before anything runs"
	fi
	rm "${stray}"
done
# git cannot answer: a setting it reads for status alone.
git config status.branch neither
run none
if [ "${status}" = 0 ] || ! has 'git status could not read the checkout before anything runs' || has 'Checking the tag'; then
	wrong 'it went on where git could not say whether anything changed'
else
	echo 'ok    where git cannot say whether anything changed, it stops before anything runs'
fi
git config --unset status.branch
mkdir scratch .editor
: >scratch/notes
: >.editor/settings

git checkout -q main
run none
if [ "${status}" = 0 ] || ! has "HEAD is $(git rev-parse HEAD) but ${tag} points at" || has 'Checking the tag'; then
	wrong 'another commit checked out did not stop it before anything ran'
else
	echo 'ok    another commit checked out stops it before anything runs'
fi
git checkout -q --detach "${tag}"

# The default branch trusts the tag's signer no more, and the server has a tag
# with the branch's name, on the commit that still did.
trusting=$(git rev-parse main)
git push -q origin "${trusting}:refs/tags/main"
git checkout -q main
: >.github/commit-signers
printf 'other@example.invalid namespaces="git" %s\n' "$(cut -d' ' -f1,2 "${tmp}/release.pub")" >.github/commit-signers
git commit -q -m 'the signer goes' .github/commit-signers
git push -q origin main:refs/heads/main
# The push moved this too. The maintainer's checkout has not heard of it.
git update-ref refs/remotes/origin/main "${trusting}"
git checkout -q --detach "${tag}"
run none
if [ "${status}" = 0 ] || ! has "is not signed by a key in refs/remotes/origin/main's"; then
	wrong 'it checked the tag against signers the default branch no longer trusts'
elif ! has "${tag} is not a tag this script signs for" || has 'Downloading the draft release'; then
	# The check's own words are not enough: until 25 December 2026 this passed a
	# release.ps1 that went on after them.
	wrong 'it went on after the check had refused the tag'
else
	echo 'ok    the signers are the ones the default branch has now, whatever tags the server has, and it ends there'
fi
git push -q origin :refs/tags/main
git push -q --force origin "${trusting}:refs/heads/main"

# Without an answer from GitHub, what is here may be a signer who is gone.
git remote set-url origin "${tmp}/gone.git"
run none
if [ "${status}" = 0 ] || ! has 'Could not fetch the default branch' || has "release tag ${tag}: annotated"; then
	wrong 'it checked the tag without asking who signs now'
else
	echo 'ok    where the default branch cannot be fetched, it stops before it checks the tag'
fi
git remote set-url origin "${origin}"

run none
if [ "${status}" = 0 ] || ! has "release tag ${tag}: annotated, named ${tag}" || ! has "No release found for ${tag}"; then
	wrong "the tag's own check did not run, or the missing draft did not stop it"
elif ran_main; then
	wrong "it ran the default branch's copy of the check"
else
	echo "ok    the tag's own check runs, and nothing of the default branch's; folders of notes and of an editor git ignores may stay"
fi

run dropped
if [ "${status}" = 0 ] || ! has "The release for ${tag} is there, but downloading it failed" || has 'No release found'; then
	wrong 'it took a download that failed for a release that is not there'
else
	echo 'ok    a download that failed is not taken for a release that is not there'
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

	run planted
	if [ -e "${tmp}/planted-ran" ]; then
		wrong 'a program called git in the checkout was run'
	elif [ "${status}" = 0 ] || ! has 'build script matches' || ! has 'git.cmd' || [ -e "${signature}" ]; then
		wrong 'a program put into the checkout while it ran did not stop it before the rebuild'
	else
		echo 'ok    a program put into the checkout while it runs is not run, and stops it before the rebuild'
	fi
	rm -f git.cmd

	# Drafts that are not the tag's, each with a list that agrees with it
	# unless the list is what is wrong.
	unsigned() { # $1 what, $2 what it has to say, [$3 what it must not have said yet]
		run draft "${tmp}/other"
		if [ "${status}" = 0 ] || ! has "$2" || ! has 'Nothing was signed' || [ -e "${signature}" ] ||
			{ [ -n "${3-}" ] && has "$3"; }; then
			wrong "$1 did not stop it"
		else
			echo "ok    $1 is not signed"
		fi
		rm -rf "${tmp}/other"
		cp -R "${draft}" "${tmp}/other"
	}
	cp -R "${draft}" "${tmp}/other"
	printf 'something else\n' >"${tmp}/other/rootwelld_${tag}_linux_arm64"
	list "${tmp}/other"
	unsigned 'a draft with a file that is not what the tag builds' "differs: rootwelld_${tag}_linux_arm64"
	printf 'one more\n' >"${tmp}/other/rootwell_${tag}_linux_amd64"
	list "${tmp}/other"
	unsigned 'a draft with a file the tag does not build' "rootwell_${tag}_linux_amd64 (not rebuilt here)"
	printf 'one more\n' >"${tmp}/other/extra"
	unsigned 'a draft with a file its list does not name' 'does not say exactly what the draft holds' 'Build record'
	rm "${tmp}/other/SHA256SUMS"
	unsigned 'a draft without a list' 'The draft has no SHA256SUMS' 'Checking the list'
	rm "${tmp}/other/BUILD"
	unsigned 'a draft without a record' 'The draft has no BUILD record' 'Checking the list'
	sed '6p' "${draft}/BUILD" >"${tmp}/other/BUILD"
	list "${tmp}/other"
	unsigned 'a draft whose record names two build scripts' 'not the eight lines' 'Build record'
	sed 's/^commit ......../commit 00000000/' "${draft}/BUILD" >"${tmp}/other/BUILD"
	list "${tmp}/other"
	unsigned 'a draft built from another commit' 'The build records commit 00000000' 'Rebuilding locally'
	sed 's/^buildscript ......../buildscript 00000000/' "${draft}/BUILD" >"${tmp}/other/BUILD"
	list "${tmp}/other"
	unsigned 'a draft built by another script' "was not built by ${tag}'s own scripts/build.sh" 'Rebuilding locally'

	# Tags that are wrong themselves, each with the draft a good one would have.
	released=${tag}
	candidate() { # $1 its number; what is wrong with it is changed in the checkout
		tag="${released}-rc$1"
		signature="${repo}/dist/${tag}/SHA256SUMS.sig"
		git commit -q -a -m "${tag}"
		git push -q --force origin HEAD:refs/heads/main
		git -c user.signingkey="${tmp}/maintainer" tag -s -m "${tag}" "${tag}"
		rm -rf "${tmp}/other"
		git show "${released}:scripts/build.sh" >"${tmp}/good-build"
		bash "${tmp}/good-build" "${tag}" "${tmp}/other"
		sed "s/^tag .*/tag ${tag}/; s/^commit .*/commit $(git rev-parse HEAD)/; s/^buildscript .*/buildscript $(git show "${tag}:scripts/build.sh" | sha256sum | cut -c1-64)/" \
			"${draft}/BUILD" >"${tmp}/other/BUILD"
		list "${tmp}/other"
	}
	echo 'exit 1' >>scripts/build.sh
	candidate 1
	unsigned 'a draft of a tag that does not build here' 'The local rebuild failed' ' identical, '
	git checkout -q --detach "${released}"
	git rm -q .allowed_signers
	candidate 2
	unsigned 'a draft of a tag that names no release key' '.allowed_signers is missing from the tag' 'Signed.'
	git push -q --force origin "${trusting}:refs/heads/main"
	tag=${released}
	signature="${repo}/dist/${tag}/SHA256SUMS.sig"
	git checkout -q --detach "${tag}"
	git tag -d "${tag}-rc1" "${tag}-rc2" >/dev/null

	# What a person's own check would refuse is not left there to upload.
	key=maintainer
	run draft
	if [ "${status}" = 0 ] || ! has '7 identical, 0 different' || ! has 'did not verify against .allowed_signers' ||
		has 'Signed.' || [ -e "${signature}" ]; then
		wrong 'a signature by a key the tag does not name was left, or called one'
	else
		echo 'ok    a signature by a key the tag does not name is taken away, and nothing is called signed'
	fi
	key=gitconfig # an empty file
	run draft
	key=release
	if [ "${status}" = 0 ] || ! has '7 identical, 0 different' || ! has 'Signing failed.' ||
		has 'Verifying the signature' || [ -e "${signature}" ]; then
		wrong 'it went on where the key signed nothing'
	else
		echo 'ok    where the key signs nothing, it stops there and leaves nothing'
	fi

	run draft
	if [ "${status}" != 0 ] || ! has '7 identical, 0 different' || ! has 'Signed.' || [ ! -f "${signature}" ]; then
		wrong 'a draft that matches was not rebuilt, compared and signed'
	elif ! ssh-keygen -Y verify -f .allowed_signers -I releases@denyfirst.dev -n "${namespace}" \
		-s "${signature}" <"${repo}/dist/${tag}/SHA256SUMS" >"${tmp}/out" 2>&1; then
		wrong 'the signature does not verify for Rootwell releases'
	elif ran_main; then
		wrong "it ran the default branch's copy of the check"
	else
		echo 'ok    a draft that matches is rebuilt, compared and signed, and the signature verifies'
	fi

	# The dry run's lines and the release's, as they are pasted, in the folder
	# somebody works in: main, with a file git ignores where the build looks.
	git checkout -q main
	: >scripts/build.log
	tr -d '\r' <"${here}/docs/releasing.md" | sed "s/v0\.1\.0\(-rc1\)\{0,1\}/${tag}/g" | awk -v out="${tmp}/lines" '
		/^```/ { on = 0 }
		/^git worktree add / { on = 1; n++ }
		/^Set-Location \.\.\\rootwell$/ { on = 2; m++ }
		on == 1 { print >(out "-sign" n) }
		on == 2 { print >(out "-away" m) }
		/^powershell\.exe / || /^git worktree remove / { on = 0 }'
	own="${tmp}/rootwell-release"
	paste() { # $1 the lines, in a window opened in the folder somebody works in
		PATH="${stubs}:${PATH}" GH_STUB=draft GH_DRAFT="${draft}" \
			powershell.exe -NoProfile -NonInteractive -Command - <"$1" >"${tmp}/out" 2>&1 || true
	}
	for n in 1 2; do
		if ! grep -q '^powershell\.exe ' "${tmp}/lines-sign${n}" 2>/dev/null ||
			! grep -q '^git worktree remove ' "${tmp}/lines-away${n}" 2>/dev/null; then
			echo 'docs/releasing.md no longer signs in a folder of its own twice, and takes it away each time' >"${tmp}/out"
			wrong "the documented lines are not the ones this runs (${n})"
			continue
		fi
		sed "s|^\(powershell\.exe .*\)\$|\1 -SigningKey \"${tmp}/release\"|" "${tmp}/lines-sign${n}" >"${tmp}/sign"
		paste "${tmp}/sign"
		if [ ! -f "${own}/dist/${tag}/SHA256SUMS.sig" ]; then
			wrong "the documented lines signed nothing in a folder of the tag's own (${n})"
			continue
		fi
		{ echo 'Set-Location ..\rootwell-release' && cat "${tmp}/lines-away${n}"; } >"${tmp}/away"
		paste "${tmp}/away"
		if [ -e "${own}" ] || [ "$(git worktree list | wc -l)" -ne 1 ]; then
			wrong "the documented lines left the folder they signed in (${n})"
			rm -rf "${own}"
			git worktree prune
		else
			echo "ok    the documented lines sign in a folder of the tag's own, and take it away again (${n})"
		fi
	done
	[ ! -e "${tmp}/lines-sign3" ] || wrong 'docs/releasing.md signs in a third place this does not run'
fi

[ "${failed}" -eq 0 ] || {
	echo 'release.ps1 did something wrong' >&2
	exit 1
}
echo "release.ps1 ran only the tag's own files and refused what it must."
