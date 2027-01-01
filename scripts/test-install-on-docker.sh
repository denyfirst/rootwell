#!/bin/sh
# Installs a release with install.sh on a real Docker, upgrades it, and goes
# back, with the release's own files and nothing in their place (ADR 0122).
#
# test-install-script.sh runs install.sh against a stand-in for Docker, where
# it can be stopped at every step. A stand-in does what its writer thought
# Docker and Rootwell do: its restore never asked for a terminal, the real one
# did, and install.sh --back failed on every server until 25 December 2026.
#
#   sudo sh scripts/test-install-on-docker.sh OLD NEW
#
# OLD and NEW are what scripts/build.sh wrote for v0.0.0-rc1 and v0.0.0-rc2.
# Docker needs its newer image store, which loads a release's image file, so
# nothing is fetched. It writes /etc/rootwell, /srv/rootwell and
# /usr/local/sbin/rootwell-deliver, uses port 4180 and removes what it made, so it is for a machine thrown away after:
# it asks for ROOTWELL_INSTALL_DRILL=1, and stops where Rootwell is installed.
set -eu

[ "$#" = 2 ] || { echo 'usage: test-install-on-docker.sh OLD NEW' >&2; exit 2; }
old=$(cd "$1" && pwd)
new=$(cd "$2" && pwd)
etc=/etc/rootwell srv=/srv/rootwell helper=/usr/local/sbin/rootwell-deliver
label=org.opencontainers.image.source=https://github.com/denyfirst/rootwell
if [ "${ROOTWELL_INSTALL_DRILL:-}" != 1 ] || [ "$(id -u)" != 0 ]; then
  echo 'this drill installs Rootwell as root: run it on a machine thrown away after, with ROOTWELL_INSTALL_DRILL=1' >&2
  exit 1
fi
if [ -e "${etc}" ] || [ -e "${srv}" ] || [ -e "${helper}" ] || [ -n "$(docker ps -aq --filter "label=${label}")" ]; then
  echo 'Rootwell is installed on this machine: nothing was done' >&2
  exit 1
fi

tmp=$(mktemp -d)
made=no
cleanup() {
  if [ "${made}" = yes ]; then
    (cd "${etc}" 2>/dev/null && docker compose down --remove-orphans >/dev/null 2>&1) || true
    rm -rf -- "${etc}" "${srv}" "${helper}" "${helper}.new"
  fi
  rm -rf -- "${tmp}"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# The recovery code and the setup link are a throwaway vault's. They stay out
# of the log all the same: whoever reads one there should always be alarmed.
said() {
  tr -d '\r' <"${tmp}/out" | sed -E 's/\x1b\[[0-9;?]*[A-Za-z]//g; s/RW1-[A-Z2-7-]+/[recovery code]/g; s/#code=.*/#code=[setup code]/
    s/^ +[a-z0-9]+(-[a-z0-9]+){3}$/  [setup code]/'
}
wrong() {
  echo "WRONG: $1" >&2
  said | sed 's/^/      /' >&2
  exit 1
}

on_terminal() { # $1 the folder, then install.sh's options; types SAVED once it is asked for
  folder=$1
  shift
  rm -f "${tmp}/done"
  : >"${tmp}/out"
  status=0
  {
    until [ -e "${tmp}/done" ] || grep -q 'Type SAVED' "${tmp}/out"; do sleep 0.2; done
    [ -e "${tmp}/done" ] || printf 'SAVED\r'
    until [ -e "${tmp}/done" ]; do sleep 0.2; done
  } | {
    cd "${folder}"
    timeout 300 env TERM=xterm script -qfec "sh install.sh $*" "${tmp}/out" >/dev/null 2>&1 || status=$?
    echo "${status}" >"${tmp}/status"
    : >"${tmp}/done"
  }
  status=$(cat "${tmp}/status")
}
plain() { # the same with no terminal, as from a script
  folder=$1
  shift
  status=0
  (cd "${folder}" && timeout 300 sh install.sh "$@") </dev/null >"${tmp}/out" 2>&1 || status=$?
}

# Which vault answers is told by its certificate authority: every vault makes
# its own. The page then has to verify against it; before the first account is
# made, the sign-in page leads to the one that makes it.
authority() {
  curl -4 -sSk --fail --retry 10 --retry-connrefused --retry-delay 1 https://localhost:4180/rootwell-ca.pem -o "${tmp}/ca.pem" 2>>"${tmp}/out" &&
    curl -4 -sSL --fail --cacert "${tmp}/ca.pem" https://localhost:4180/login -o "${tmp}/page" 2>>"${tmp}/out" &&
    grep -q '<title>.* Rootwell</title>' "${tmp}/page" &&
    sha256sum <"${tmp}/ca.pem" | cut -c1-64
}
# The file the browser's warning ends with is what Rootwell shows, and every
# account can read it, as the one that comes over SSH has to (ADR 0131).
kept() {
  cmp -s "${etc}/rootwell-ca.pem" "${tmp}/ca.pem" || wrong "after $1, ${etc}/rootwell-ca.pem is not the authority Rootwell shows"
  [ "$(stat -c '%U %a' "${etc}/rootwell-ca.pem")" = 'root 644' ] || wrong "after $1, ${etc}/rootwell-ca.pem is not a file of root's that all can read"
}
runs() { # $1 a release: it is the one installed, and the one Docker runs
  id=$(cd "${etc}" && docker compose ps -q --status running rootwell) && [ -n "${id}" ] &&
    [ "$(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "${id}")" = "$1" ] &&
    [ "$(cat "${etc}/release")" = "$1" ]
}
# The program that puts certificates in their place came out of the image: it is
# the one of the release that runs, only root can change it, nobody else gets
# into its folder, and that folder is what Rootwell sees and cannot write
# (ADR 0136). The container it was taken out of is gone.
helps() {
  [ "$("${helper}" --version)" = "rootwell-deliver $2" ] || wrong "after $1, ${helper} is $("${helper}" --version 2>&1), not of $2"
  [ "$(stat -c '%u:%g %a' "${helper}" "${srv}/delivery" | tr '\n' ' ')" = '0:0 755 0:65532 750 ' ] || wrong "after $1, others get at ${helper} or into its folder"
  sees=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/delivery"}}{{.Source}} {{.RW}}{{end}}{{end}}' "${id}")
  [ "${sees}" = "${srv}/delivery false" ] || wrong "after $1, Rootwell sees '${sees}' at /delivery"
  [ -z "$(docker ps -aq --filter label=dev.denyfirst.rootwell=install)" ] || wrong "after $1, the container the program was taken out of is left"
}
data() { sed -n 's/^ROOTWELL_DATA_DIR=//p' "${etc}/.env"; }
state() { # $1 what was done, $2 the release that must run, $3 the authority it must have, $4 its data directory
  [ "${status}" = 0 ] || wrong "$1 ended with ${status}"
  runs "$2" || wrong "after $1, $2 does not run"
  [ "$(authority)" = "$3" ] || wrong "after $1, another vault answers"
  [ "$(data)" = "$4" ] || wrong "after $1, the vault is in $(data), not in $4"
  kept "$1"
  helps "$1" "$2"
  echo "ok    $1"
}

made=yes
on_terminal "${old}" --version=v0.0.0-rc1 "--image=rootwell-image_v0.0.0-rc1.tar"
[ "${status}" = 0 ] || wrong "the first install ended with ${status}"
first=$(authority) || wrong 'after the first install, no sign-in page answers'
state 'a first install, on a terminal' v0.0.0-rc1 "${first}" "${srv}/data"
grep -q '/setup#code=' "${tmp}/out" || wrong 'the first install gave no setup link'
# On a real terminal of Docker's, rootwelld marks the recovery code and the link.
grep -qF "$(printf '\033[30;43mRW1-')" "${tmp}/out" || wrong 'the recovery code does not stand out'
grep -qF "$(printf '\033[32mhttps://localhost:4180/setup#code=\033[1m')" "${tmp}/out" || wrong 'the setup link does not stand out'

# A browser keeps the pages' files (ADR 0127). An image records no file times, so
# only a release that is installed shows whether it can: asked again with what the
# first answer named, the second one is 304 and holds nothing.
file=https://localhost:4180/rootwell.css
etag=$(curl -4 -sS --fail --cacert "${tmp}/ca.pem" -D - -o /dev/null "${file}" | tr -d '\r' | sed -n 's/^[Ee][Tt][Aa][Gg]: //p')
again=$(curl -4 -sS --cacert "${tmp}/ca.pem" -H "If-None-Match: ${etag}" -o "${tmp}/again" -w '%{http_code} %{size_download}' "${file}")
if [ -z "${etag}" ] || [ "${again}" != '304 0' ]; then
  wrong "a browser gets the pages' files again on every page: ${again}, ETag '${etag}'"
fi
echo "ok    a browser keeps the pages' files"

on_terminal "${new}" --version=v0.0.0-rc2 "--image=rootwell-image_v0.0.0-rc2.tar"
state 'an upgrade, on a terminal' v0.0.0-rc2 "${first}" "${srv}/data"

# The newer release changes its vault: going back must not bring that along.
# As docs/install.md says it, without a terminal.
changed() {
  (cd "${etc}" && docker compose stop rootwell &&
    docker compose run --rm -T maintenance serving-names /data /key/instance.key 192.0.2.7 &&
    docker compose run --rm -T maintenance authority /data /key/instance.key | tee rootwell-ca.pem &&
    docker compose up -d rootwell) </dev/null >"${tmp}/out" 2>&1 || wrong 'the vault could not be changed under the newer release'
  second=$(authority) || wrong 'the newer release does not answer after its vault changed'
  [ "${second}" != "${first}" ] || wrong 'the change to the vault does not show'
  kept 'new names'
}
changed

on_terminal "${new}" --back "--image=${old}/rootwell-image_v0.0.0-rc1.tar"
state 'going back, on a terminal, to the vault from before the upgrade' v0.0.0-rc1 "${first}" "${srv}/data-v0.0.0-rc1"
[ -s "${srv}/data/rootwell.db" ] || wrong 'the vault the newer release used is gone'
on_terminal "${new}" --back
state 'the same line again, which goes back no further' v0.0.0-rc1 "${first}" "${srv}/data-v0.0.0-rc1"

plain "${new}" --version=v0.0.0-rc2 "--image=rootwell-image_v0.0.0-rc2.tar"
state 'an upgrade without a terminal' v0.0.0-rc2 "${first}" "${srv}/data-v0.0.0-rc1"
changed
plain "${new}" --back "--image=${old}/rootwell-image_v0.0.0-rc1.tar"
state 'going back without a terminal' v0.0.0-rc1 "${first}" "${srv}/data-v0.0.0-rc1-2"

echo 'install.sh installed, upgraded and went back twice on a real Docker.'
