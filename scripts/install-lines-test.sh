#!/bin/sh
# Runs the install lines of docs/install.md as an operator pastes them: each
# line runs whether or not the one before it worked. The release is a build
# from scripts/build.sh, served from this machine instead of GitHub and signed
# with a throwaway key instead of denyfirst's. Mohur's test, for Rootwell's
# two blocks: with the registry, and without it.
#
#   sh scripts/install-lines-test.sh <build dir>
#     Every case, with a stand-in for sudo that keeps what the lines hand to
#     root and runs nothing. A good release reaches it with exactly the checked
#     files, also when each download drops twice and is tried again. A changed
#     file, another key, a signature made for another use,
#     another release's or another product's list, a list that does not name a
#     file exactly once and as plain text, no signature or a missing file makes
#     the lines print STOP and remove the download, so root is handed nothing
#     to install.
#   sh scripts/install-lines-test.sh --install [--offline] <build dir>
#     Only a good release, installed for real with sudo, from a terminal:
#     making the vault asks for SAVED. --offline runs the block without a
#     registry. A test machine runs it.
set -eu

install=no offline=no
while [ "$#" -gt 0 ]; do
	case "$1" in
	--install) install=yes ;;
	--offline) offline=yes ;;
	*) break ;;
	esac
	shift
done
[ "$#" = 1 ] || { echo "usage: $0 [--install [--offline]] <build dir>" >&2; exit 2; }
build=$(cd "$1" && pwd)
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
fail() {
	printf 'install lines: %s\n' "$1" >&2
	exit 1
}
# What Rootwell's signatures are for. The release key signs other products too.
namespace=rootwell-release@denyfirst.dev

daemon=$(cd "${build}" && ls rootwelld_v*_linux_amd64)
version=${daemon#rootwelld_}
version=${version%_linux_amd64}
image="rootwell-image_${version}.tar"
for f in install.sh docker-compose.yml "${image}"; do
	[ -f "${build}/${f}" ] || fail "${build} holds no ${f}"
done
# The list as the release workflow writes it, over every file of the build.
(cd "${build}" && sha256sum -- * | grep -v ' SHA256SUMS' | sort -k2) >"${tmp}/SHA256SUMS"

# A block: the sh block after its marker in install.md.
block() {
	awk -v marker="$1" 'index($0, marker) == 1 { m = 1; next }
		m == 1 && /^```sh$/ { m = 2; next }
		m == 2 && /^```$/ { exit }
		m == 2 { print }' "${root}/docs/install.md" >"$2"
	[ -s "$2" ] || fail "install.md has no lines after: $1"
}
block '<!-- scripts/install-lines-test.sh runs these lines as they are here. -->' "${tmp}/online"
block '<!-- scripts/install-lines-test.sh runs these lines too, without a registry. -->' "${tmp}/offline"

# The key type and the key, wherever the line's options put them.
key=$(awk '$1 == "releases@denyfirst.dev" { for (i = 2; i < NF; i++) if ($i == "ssh-ed25519") { print $i, $(i + 1); exit } }' "${root}/.allowed_signers")
[ -n "${key}" ] || fail '.allowed_signers holds no release key'
once() {
	[ "$(grep -cF -- "$2" "$1")" = 1 ] || fail "install.md's lines do not hold this once: $2"
}
# shellcheck disable=SC2016 # the lines' own text, ${V} and all
for lines in "${tmp}/online" "${tmp}/offline"; do
	once "${lines}" "echo 'releases@denyfirst.dev ${key}' > allowed_signers"
	# The release the lines install: none yet, or the newest. A release's own
	# pages have to name it (check-release-tag.sh).
	grep -Eqx 'V=v(X\.Y\.Z|[0-9]+\.[0-9]+\.[0-9]+)' "${lines}" || fail "install.md's lines do not name a release"
	once "${lines}" 'V=v'
	once "${lines}" 'https://github.com/denyfirst/rootwell/releases/download/${V}/'
	once "${lines}" 'sudo sh install.sh --version="${V}"'
	once "${lines}" "-n ${namespace} "
done
# shellcheck disable=SC2016 # the lines' own text
once "${tmp}/offline" '--image="rootwell-image_${V}.tar"'
# A person checking a release by hand writes out the same key, as a line of
# its own, fetches none, and checks the same namespace. Nothing runs these
# lines, so they are read whole.
[ "$(grep -cxF -- "echo 'releases@denyfirst.dev ${key}' > allowed_signers" "${root}/docs/verify.md")" = 1 ] ||
	fail "verify.md does not write out the release key as a line of its own"
! grep -n 'allowed_signers' "${root}/docs/verify.md" "${root}/docs/install.md" | grep -E 'curl|wget' ||
	fail 'the key is fetched, not written out'
once "${root}/docs/verify.md" "-n ${namespace} "
# And everything else that signs or checks a release names the same one: a
# list signed for another is a list no install takes.
once "${root}/scripts/release.ps1" "\$Namespace = '${namespace}'"
once "${root}/.github/workflows/reproduce.yml" "-n ${namespace} "
once "${root}/.allowed_signers" "releases@denyfirst.dev namespaces=\"${namespace}\" ${key} "

# The same lines, with this build's version, the release served from here and
# the throwaway key. Nothing else in them changes.
ssh-keygen -q -t ed25519 -N '' -C test -f "${tmp}/key"
ssh-keygen -q -t ed25519 -N '' -C other -f "${tmp}/other"
served="${tmp}/served"
here=$(mkdir -p "${served}" && cd "${served}" && { pwd -W 2>/dev/null || pwd; })
case "${here}" in /*) ;; *) here="/${here}" ;; esac
for kind in online offline; do
	sed -e "s|^V=v.*\$|V=${version}|" \
		-e "s|https://github\.com/denyfirst/rootwell/releases/download/|file://${here}/|" \
		-e "s|${key}|$(cut -d' ' -f1,2 "${tmp}/key.pub")|" "${tmp}/${kind}" >"${tmp}/${kind}.sh"
	! grep -q 'github\.com' "${tmp}/${kind}.sh" || fail 'the lines would still reach GitHub'
done

rel="${served}/${version}"
release() {
	rm -rf "${served}"
	mkdir -p "${rel}"
	cp "${build}/install.sh" "${build}/docker-compose.yml" "${build}/${image}" "${tmp}/SHA256SUMS" "${rel}/"
}
sign() {
	rm -f "${rel}/SHA256SUMS.sig"
	ssh-keygen -q -Y sign -f "${1:-${tmp}/key}" -n "${2:-${namespace}}" "${rel}/SHA256SUMS" 2>/dev/null
}

if [ "${install}" = yes ]; then
	kind=online
	[ "${offline}" = yes ] && kind=offline
	release
	sign
	mkdir "${tmp}/home"
	# Not through a pipe: making the vault needs the terminal.
	(cd "${tmp}/home" && HOME="${tmp}/home" sh "${tmp}/${kind}.sh")
	exit 0
fi

# Stands in for sudo: keeps the command and the files it would act on.
mkdir "${tmp}/bin"
cat >"${tmp}/bin/sudo" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >"${STUB}/command"
mkdir "${STUB}/files" && cp -R . "${STUB}/files/"
EOF
chmod 755 "${tmp}/bin/sudo"
# The lines wait before they try a download again. Not here: a file that is
# missing is asked for three times in each of the cases below.
printf '#!/bin/sh\n' >"${tmp}/bin/sleep"
chmod 755 "${tmp}/bin/sleep"
# Stands in for a connection that drops: the first try of each file fails as a
# reset does and leaves a part of it, the second one of install.sh too, and the
# next goes to curl. Nothing is asked for once more after that.
mkdir "${tmp}/flaky"
cat >"${tmp}/flaky/curl" <<EOF
#!/bin/sh
for a in "\$@"; do last=\$a; done
name=\$(basename "\${last}")
printf x >>"\${FLAKY}/\${name}"
case "\${name} \$(cat "\${FLAKY}/\${name}")" in
*' x') printf 'a part' >"\${name}" ;;
'install.sh xx') ;;
*) exec '$(command -v curl)' "\$@" ;;
esac
echo 'curl: (35) Recv failure: Connection reset by peer' >&2
exit 35
EOF
chmod 755 "${tmp}/flaky/curl"
front=''
lines() { # $1 block, [$2 the shell that runs it, with its options, $3 the folder it is pasted in]
	if [ -z "${3:-}" ]; then
		rm -rf "${tmp:?}/home"
		mkdir "${tmp}/home"
	fi
	rm -rf "${tmp:?}/stub"
	mkdir "${tmp}/stub"
	# shellcheck disable=SC2086 # the shell's name and its options, split
	(cd "${tmp}/home${3:+/$3}" && HOME="${tmp}/home" PATH="${front}${tmp}/bin:${PATH}" STUB="${tmp}/stub" ${2:-sh} "${tmp}/$1.sh") >"${tmp}/out" 2>&1 || true
}
handed() { (cd "${tmp}/stub/files" 2>/dev/null && ls -A | LC_ALL=C sort | tr '\n' ' '); }
same() { # the files root was handed are the build's
	for f in "$@"; do cmp -s "${tmp}/stub/files/${f}" "${build}/${f}" || return 1; done
}
failed=0
wrong() {
	echo "WRONG: $1"
	sed 's/^/      /' "${tmp}/out"
	failed=1
}
verified() {
	grep -q "^Good \"${namespace}\" signature for releases@denyfirst.dev" "${tmp}/out" &&
		grep -qx 'install.sh: OK' "${tmp}/out" && grep -qx 'docker-compose.yml: OK' "${tmp}/out" &&
		! grep -q '^STOP' "${tmp}/out"
}

release
sign
lines online
if ! verified; then
	wrong 'a good release did not verify'
elif [ "$(cat "${tmp}/stub/command")" != "sh install.sh --version=${version}" ] ||
	[ "$(handed)" != "docker-compose.yml install.sh " ] || ! same install.sh docker-compose.yml; then
	wrong "a good release did not hand root its two checked files: $(handed)"
else
	echo 'ok    a good release reaches the install with its checked files'
fi
# Pasted again where the first paste left the person, as after an install that
# stopped: the same folder, not one inside it (ADR 0126).
lines online sh "rootwell-${version}"
if ! verified || ! same install.sh docker-compose.yml; then
	wrong 'the lines pasted again in their folder did not reach the install'
elif [ "$(cd "${tmp}/home" && find . -type d | LC_ALL=C sort | tr '\n' ' ')" != ". ./rootwell-${version} " ]; then
	wrong 'the lines pasted again made a folder inside the first one'
else
	echo 'ok    the lines pasted again in their folder start over in the same one'
fi

lines offline
if ! verified || ! grep -qx "${image}: OK" "${tmp}/out"; then
	wrong 'a good release did not verify without a registry'
elif [ "$(cat "${tmp}/stub/command")" != "sh install.sh --version=${version} --image=${image}" ] ||
	[ "$(handed)" != "docker-compose.yml install.sh ${image} " ] ||
	! same install.sh docker-compose.yml "${image}"; then
	wrong "a good release did not hand root its three checked files: $(handed)"
else
	echo 'ok    without a registry, a good release reaches the install with its checked files and image'
fi

for kind in online offline; do
	rm -rf "${tmp}/tries"
	mkdir "${tmp}/tries"
	front="${tmp}/flaky:"
	export FLAKY="${tmp}/tries"
	lines "${kind}"
	front=''
	files='install.sh docker-compose.yml'
	[ "${kind}" = online ] || files="${files} ${image}"
	asked='' came=''
	for f in ${files} SHA256SUMS SHA256SUMS.sig; do
		asked="${asked} ${f}:$(cat "${tmp}/tries/${f}" 2>/dev/null || true)"
		if [ "${f}" = install.sh ]; then came="${came} ${f}:xxx"; else came="${came} ${f}:xx"; fi
	done
	# shellcheck disable=SC2086 # the names, split: none holds a space
	if [ "${asked}" != "${came}" ]; then
		wrong "${kind}: a file was not asked for until it came, and no more"
	elif ! verified || ! same ${files}; then
		wrong "${kind}: a download that dropped twice was not tried again"
	else
		echo "ok    ${kind}: a download that drops twice is tried again and verifies"
	fi
done

# Both blocks, unless the case names one: each block checks the list itself.
# A third argument names the shell that runs them.
stops() {
	for kind in ${2:-online offline}; do
		case "${kind}" in
		online) what=$1 ;;
		*) what="$1, without a registry" ;;
		esac
		lines "${kind}" "${3:-sh}"
		if ! grep -qx 'STOP: the download did not verify and was removed' "${tmp}/out"; then
			wrong "${what}: no STOP"
		elif [ -n "$(handed)" ]; then
			wrong "${what}: root was handed $(handed)"
		else
			echo "ok    stopped: ${what}"
		fi
	done
}

release
sign
printf 'x' >>"${rel}/docker-compose.yml"
stops 'the compose file changed after signing'

release
sign
printf 'id\n' >>"${rel}/install.sh"
stops 'the install script changed after signing'

release
sign
printf 'x' >>"${rel}/${image}"
stops 'the image changed after signing' offline

release
sign "${tmp}/other"
stops 'a list signed by another key'

release
stops 'no signature'

# The right key, signing for another use: Porch and Mohur sign with "file".
release
sign "${tmp}/key" file
stops 'a list signed for another use than Rootwell releases'

# Another product's list, signed as Rootwell's would be, served with a script
# of somebody else's beside it. It names this version and the compose file,
# but not install.sh and not this release's image (review of 16 December
# 2026): a list that does not name a file must not vouch for it.
release
printf 'echo not Rootwell\n' >"${rel}/install.sh"
{
	grep ' docker-compose\.yml$' "${tmp}/SHA256SUMS"
	printf '%064d  porch_%s_linux_amd64\n' 0 "${version}"
} >"${rel}/SHA256SUMS"
sign
stops "another product's list, with a script beside it"

release
grep -v ' install\.sh$' "${tmp}/SHA256SUMS" >"${rel}/SHA256SUMS"
sign
stops 'a list that does not name the install script'

release
grep -v ' docker-compose\.yml$' "${tmp}/SHA256SUMS" >"${rel}/SHA256SUMS"
sign
stops 'a list that does not name the compose file'

# Named only inside a longer name, which sha256sum --ignore-missing then
# passes over: each line is matched whole.
release
sed 's/  install\.sh$/  install.sh.old/' "${tmp}/SHA256SUMS" >"${rel}/SHA256SUMS"
sign
stops 'a list that names the install script only inside another name'

# A list that names only a file the lines write themselves, whose bytes
# anybody knows: sha256sum --ignore-missing checks that one, passes over the
# rest and succeeds. Only the check that the list names the release's own
# files stops it (from the same finding's work on Porch).
release
printf 'echo not Rootwell\n' >"${rel}/install.sh"
printf '%s  allowed_signers\n' "$(printf 'releases@denyfirst.dev %s\n' "$(cut -d' ' -f1,2 "${tmp}/key.pub")" |
	sha256sum | cut -c1-64)" >"${rel}/SHA256SUMS"
sign
stops 'a list that names only the key file the lines write'

# Names are compared as plain text: a version's dots are not "any character".
release
sed "s/  rootwell-image_${version}\\.tar\$/  rootwell-image_$(printf '%s' "${version}" | tr . x).tar/" \
	"${tmp}/SHA256SUMS" >"${rel}/SHA256SUMS"
sign
stops "a list naming the image of a version that differs only where the dots are" online

release
{
	cat "${tmp}/SHA256SUMS"
	grep ' install\.sh$' "${tmp}/SHA256SUMS"
} >"${rel}/SHA256SUMS"
sign
stops 'a list that names the install script twice'

release
sed 's/  install\.sh$/  install.sh /' "${tmp}/SHA256SUMS" >"${rel}/SHA256SUMS"
sign
stops 'a list whose install script line ends in a space'

# A line sha256sum cannot read is one it warns about and passes over, so a
# script named only on such a line would go unchecked.
release
printf 'echo not Rootwell\n' >"${rel}/install.sh"
sed 's/^.\(.*  install\.sh\)$/\1/' "${tmp}/SHA256SUMS" >"${rel}/SHA256SUMS"
sign
stops 'a list whose install script line has a hash one digit short'

release
printf 'echo not Rootwell\n' >"${rel}/install.sh"
sed 's/^.\(.*  install\.sh\)$/g\1/' "${tmp}/SHA256SUMS" >"${rel}/SHA256SUMS"
sign
stops 'a list whose install script line has a hash that is not hex'

release
grep -v " ${image}\$" "${tmp}/SHA256SUMS" >"${rel}/SHA256SUMS"
sign
stops "a list that does not name this release's image"

# Another release's genuinely signed list, served as this one's: the files
# downloaded under this version's name are not on it.
release
sed "s/_${version}_/_v9.9.9_/; s/_${version}\.tar/_v9.9.9.tar/" "${tmp}/SHA256SUMS" >"${rel}/SHA256SUMS"
sign
stops "another release's list"

release
sign
rm "${rel}/docker-compose.yml"
stops 'the compose file missing from the release'

release
sign
rm "${rel}/install.sh"
stops 'the install script missing from the release'

release
sign
rm "${rel}/${image}"
stops 'the image missing from the release' offline

# A shell where a pattern that matches nothing stops the whole command, as
# zsh's does unless told otherwise and bash's does with failglob. The lines
# hold no pattern, so they act there as anywhere: a good release reaches the
# install, and a bad one is removed. The STOP branch once removed the image
# as rootwell-image_*.tar; in such a shell, with no image downloaded, that
# stopped the removal, install.sh stayed, and the last line handed it to
# root unchecked (re-review of 18 December 2026).
for shell in 'bash -O failglob' zsh; do
	if ! command -v "${shell%% *}" >/dev/null 2>&1; then
		echo "skip  ${shell%% *} is not on this machine"
		continue
	fi
	release
	sign
	lines online "${shell}"
	if ! verified || [ "$(handed)" != "docker-compose.yml install.sh " ] || ! same install.sh docker-compose.yml; then
		wrong "in ${shell}, a good release did not reach the install: $(handed)"
	else
		echo "ok    in ${shell}, a good release reaches the install with its checked files"
	fi
	lines offline "${shell}"
	if ! verified || [ "$(handed)" != "docker-compose.yml install.sh ${image} " ] ||
		! same install.sh docker-compose.yml "${image}"; then
		wrong "in ${shell}, a good release did not reach the install without a registry: $(handed)"
	else
		echo "ok    in ${shell}, without a registry, a good release reaches the install with its checked files and image"
	fi

	release
	sign
	printf 'echo not Rootwell\n' >"${rel}/install.sh"
	rm "${rel}/${image}"
	stops "in ${shell}, a changed install script served without the image" offline "${shell}"

	release
	sign
	printf 'id\n' >>"${rel}/install.sh"
	stops "in ${shell}, the install script changed after signing" 'online offline' "${shell}"
done

[ "${failed}" -eq 0 ] || fail 'the lines did something wrong'
echo 'The install lines did the right thing in every case.'
