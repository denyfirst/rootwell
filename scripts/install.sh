#!/bin/sh
# Installs or upgrades Rootwell on a Linux server, in Docker. Run as root, in
# the folder the install lines of docs/install.md downloaded and checked the
# release into: it takes docker-compose.yml from there. It comes in each
# release on the signed list (ADR 0094).
#
# First install, and upgrade (keeps the vault, the key and the settings):
#   sh install.sh --version=vX.Y.Z
#
# Optional:
#   --image=FILE  the release's rootwell-image_vX.Y.Z.tar, checked by the same
#                 lines, for a server that should not reach ghcr.io
#
# A first install:
#   - installs Docker from the system's own packages if it is missing
#     (Ubuntu 24.04 or later, Debian 13);
#   - makes the vault, the key and the backup directories, private to the
#     user the container runs as;
#   - makes the vault, showing its recovery code once (you type SAVED);
#   - starts Rootwell, and prints how to open it: the SSH line with this
#     server's address, its authority's fingerprint and, last, the setup
#     link for the first account.
# An upgrade copies the vault into the backup directory first, then starts
# the new release on it.
#
# Every check runs before the first change.
set -eu
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

refuse() { printf 'install refused: %s\n' "$1" >&2; exit 1; }
stopped() { printf 'install stopped: %s\n' "$1" >&2; exit 1; }
say() { printf '==> %s\n' "$1"; }

# A release: vX.Y.Z, or a candidate for it, vX.Y.Z-rcN. Its characters are
# checked first: grep matches line by line, so a second line could otherwise
# ride along behind a first one that matches.
release_pattern='v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?'
is_release() {
  case "$1" in '' | *[!A-Za-z0-9.-]*) return 1 ;; esac
  printf '%s\n' "$1" | grep -Eqx "${release_pattern}"
}

version='' image=''
for argument in "$@"; do
  case "${argument}" in
    --version=*) version="${argument#*=}" ;;
    --image=*) image="${argument#*=}" ;;
    *) refuse "unknown option ${argument} (options take the --name=value form)" ;;
  esac
done

etc=/etc/rootwell
srv=/srv/rootwell
uid=65532
repository=ghcr.io/denyfirst/rootwell
label=org.opencontainers.image.source=https://github.com/denyfirst/rootwell

# Docker Compose in the installation's directory, so that it reads .env and
# a docker-compose.override.yml there by itself, as a person's command does.
compose() { (cd "${etc}" && docker compose "$@"); }

# A release's place in the order of releases, as five numbers: X, Y and Z,
# then 1 for a release or 0 for a candidate, then the candidate's number. A
# release comes after every candidate for it, and rc10 after rc9.
rank() {
  printf '%s\n' "$1" | sed -nE 's/^v([0-9]+)\.([0-9]+)\.([0-9]+)$/\1 \2 \3 1 0/p
    s/^v([0-9]+)\.([0-9]+)\.([0-9]+)-rc([0-9]+)$/\1 \2 \3 0 \4/p'
}
older() { # true when release $1 comes before release $2
  printf '%s %s\n' "$(rank "$1")" "$(rank "$2")" |
    awk 'NF == 10 { for (i = 1; i <= 5; i++) if ($i != $(i + 5)) exit !($i < $(i + 5)) } { exit 1 }'
}

# A setting of the installation's .env, read without running the file.
setting() { sed -n "s/^$1=//p" "${etc}/.env" | tail -n 1; }

# --- Checks -----------------------------------------------------------------
test "$(id -u)" = 0 || refuse 'run as root: sudo sh install.sh ...'
case "$(uname -sm)" in
  'Linux x86_64' | 'Linux aarch64') ;;
  *) refuse 'Linux on x86-64 or arm64 only' ;;
esac
is_release "${version}" \
  || refuse 'give --version=vX.Y.Z (or vX.Y.Z-rcN), the release these files came from'
for tool in sed grep tar cp install systemctl; do
  command -v "${tool}" >/dev/null 2>&1 || refuse "missing ${tool}"
done

# The compose file starts one image, by digest, and builds nothing.
test -f docker-compose.yml || refuse 'run it in the folder that holds the checked docker-compose.yml'
images=$(sed -n 's/^[[:space:]]*image:[[:space:]]*//p' docker-compose.yml | sort -u)
if [ "$(printf '%s\n' "${images}" | grep -c .)" != 1 ] \
  || ! printf '%s\n' "${images}" | grep -Eqx "${repository}@sha256:[0-9a-f]{64}" \
  || grep -Eq '^[[:space:]]*build:' docker-compose.yml; then
  refuse "docker-compose.yml does not start the Rootwell image by its digest"
fi
ref="${images}"
digest="${ref#*@}"
test "${digest}" != sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  || refuse "docker-compose.yml is the repository's template, not a release's"

# The image file is the release's, and holds the image the compose file names.
if [ -n "${image}" ]; then
  test -f "${image}" || refuse "${image} is not a file"
  index=$(tar -xOf "${image}" index.json 2>/dev/null) || refuse "${image} is not an image archive"
  printf '%s\n' "${index}" | grep -qF "\"digest\":\"${digest}\"" \
    || refuse "${image} does not hold the image docker-compose.yml starts"
  printf '%s\n' "${index}" | grep -qF "\"io.containerd.image.name\":\"${repository}:${version}\"" \
    || refuse "${image} is not the image of ${version}"
fi

# What this server has already. The vault and its key decide.
upgrade=no
if test -f "${etc}/.env"; then
  data=$(setting ROOTWELL_DATA_DIR)
  keydir=$(setting ROOTWELL_KEY_DIR)
  backup=$(setting ROOTWELL_BACKUP_DIR)
  for dir in "${data}" "${keydir}" "${backup}"; do
    case "${dir}" in
      /*) ;;
      *) refuse "${etc}/.env does not name its three directories" ;;
    esac
  done
else
  data="${srv}/data" keydir="${etc}/key" backup="${srv}/backup"
fi
if test -f "${data}/rootwell.db" && test -f "${keydir}/instance.key"; then
  test -f "${etc}/docker-compose.yml" || refuse "${data} holds a vault, but ${etc} has no docker-compose.yml"
  upgrade=yes
elif test -e "${data}/rootwell.db"; then
  refuse "${data} holds a vault without its key file ${keydir}/instance.key: rebuild the key from its recovery code first (docs/CONTAINER-RECOVERY.md, Lost key file)"
elif test -e "${keydir}/instance.key"; then
  refuse "${keydir}/instance.key is there without a vault: an earlier init stopped half way. Remove that key file, then run this again"
fi

same=no
if [ "${upgrade}" = yes ]; then
  current=''
  test -f "${etc}/release" && current=$(cat "${etc}/release")
  if [ -n "${current}" ] && ! is_release "${current}"; then
    refuse "${etc}/release names ${current}, which is not a release this script can place in order: write there the release this server runs, then run this again"
  fi
  grep -qF "${ref}" "${etc}/docker-compose.yml" && same=yes
fi
if [ "${same}" = yes ]; then
  :
elif [ "${upgrade}" = yes ]; then
  if [ -n "${current}" ] && older "${version}" "${current}"; then
    refuse "this server runs ${current}, newer than ${version}. An older release must not open a vault a newer one has opened: go back from the copy the upgrade made (docs/install.md, Going back)"
  fi
  if test -e "${backup}/rootwell-before-${version}.db"; then
    refuse "${backup}/rootwell-before-${version}.db is there already: this server was upgraded to ${version} before. Move that copy away, then run this again"
  fi
else
  # Making the vault asks for SAVED on the terminal.
  test -t 0 || refuse 'run it from a terminal: making the vault shows a recovery code and asks you to type SAVED'
  if command -v ss >/dev/null 2>&1 && ss -Hltn 'sport = :4180' | grep -q .; then
    refuse 'something on this server listens on port 4180 already, where Rootwell answers'
  fi
fi

packages=''
if docker compose version >/dev/null 2>&1; then
  engine=$(docker version --format '{{.Server.Version}}' 2>/dev/null) \
    || refuse 'Docker is installed, but its service does not answer: start it (systemctl start docker), then run this again'
  test "${engine%%.*}" -ge 25 2>/dev/null || refuse "Docker ${engine} is older than 25, which loads and starts the image by its digest"
else
  # shellcheck disable=SC1091 # the system's own file
  . /etc/os-release
  case "${ID:-}:${VERSION_ID:-}" in
    ubuntu:2[4-9].* | ubuntu:[3-9][0-9].*) packages='docker.io docker-compose-v2' ;;
    debian:1[3-9] | debian:[2-9][0-9]) packages='docker.io docker-cli docker-compose' ;;
    *) refuse "Docker with docker compose is missing, and this installs it only on Ubuntu 24.04 or later and Debian 13 or later. Install it as https://docs.docker.com/engine/install/ says, then run this again" ;;
  esac
  command -v apt-get >/dev/null 2>&1 || refuse 'missing apt-get'
fi

if [ "${same}" = yes ]; then
  say "This server runs ${version} already"
  compose up -d rootwell
  exit 0
fi

# --- Changes ----------------------------------------------------------------
if [ -n "${packages}" ]; then
  say "Installing Docker from this system's packages: ${packages}"
  apt-get update -q
  # shellcheck disable=SC2086 # the package names are words
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q ${packages}
  systemctl enable --now docker
  docker compose version >/dev/null 2>&1 || stopped 'Docker was installed, but docker compose does not answer'
fi

# The image before anything of Rootwell's changes, so that a failed pull or
# load leaves the server as it was.
if [ -n "${image}" ]; then
  say "Loading the image from ${image}"
  docker load -q -i "${image}" >/dev/null || stopped "Docker could not load ${image}; nothing of Rootwell's was changed"
else
  say "Pulling ${ref}"
  docker pull -q "${ref}" >/dev/null || stopped "the image could not be pulled from ghcr.io; nothing of Rootwell's was changed. A server that cannot reach it takes the image file instead (docs/install.md, Without a registry)"
fi
docker image inspect "${ref}" >/dev/null 2>&1 || stopped "Docker does not find ${ref}; nothing of Rootwell's was changed"

started() {
  # The service prints its authority's fingerprint once it answers.
  tries=0
  until compose logs --no-log-prefix rootwell 2>/dev/null | grep -q 'fingerprint is'; do
    tries=$((tries + 1))
    if [ "${tries}" -ge 60 ]; then
      compose logs --no-log-prefix --tail 20 rootwell >&2 || true
      return 1
    fi
    sleep 1
  done
  sleep 2
  compose ps --status running --services 2>/dev/null | grep -qx rootwell
}

if [ "${upgrade}" = yes ]; then
  say "Stopping Rootwell ${current:-}"
  compose stop rootwell
  say "Copying the vault to ${backup}/rootwell-before-${version}.db"
  cp -a "${data}/rootwell.db" "${backup}/rootwell-before-${version}.db"
  # The compose file of the release this server leaves, which going back starts again.
  cp "${etc}/docker-compose.yml" "${etc}/docker-compose-${current:-previous}.yml"
  install -m 0644 docker-compose.yml "${etc}/docker-compose.yml"
  printf '%s\n' "${version}" >"${etc}/release"
  say "Starting Rootwell ${version}"
  compose up -d rootwell
  started || stopped "Rootwell ${version} did not start on the vault; the copy from before is ${backup}/rootwell-before-${version}.db (docs/install.md, Going back)"
  # Every Rootwell image no container uses now, picked by the label each one
  # carries, so no other image on the server is touched.
  docker image prune -a -f --filter "label=${label}" >/dev/null || true
  compose logs --no-log-prefix rootwell | grep -A1 'fingerprint is'
  say "Rootwell ${version} runs. Everyone signs in again: sessions live in memory."
  exit 0
fi

say "Making ${data}, ${keydir} and ${backup}, private to user ${uid}"
install -d -m 0755 "${etc}" "${srv}"
install -d -m 0700 -o "${uid}" -g "${uid}" "${data}" "${keydir}" "${backup}"
install -m 0644 docker-compose.yml "${etc}/docker-compose.yml"
printf '%s\n' "ROOTWELL_UID=${uid}" "ROOTWELL_GID=${uid}" "ROOTWELL_DATA_DIR=${data}" \
  "ROOTWELL_KEY_DIR=${keydir}" "ROOTWELL_BACKUP_DIR=${backup}" >"${etc}/.env"
printf '%s\n' "${version}" >"${etc}/release"

say 'Making the vault. Write its recovery code down, keep it away from this server, then type SAVED.'
compose run --rm maintenance init /data /key/instance.key --no-setup-code \
  || stopped 'the vault was not made. Run the same command again to start over'

say "Starting Rootwell ${version}"
compose up -d rootwell
started || stopped "Rootwell did not start; see: cd ${etc} && sudo docker compose logs rootwell"

# What the person needs, in order, with the setup link last, where it is
# easy to find: the address they reach this server at, and the fingerprint
# of the authority Rootwell made on its first start.
fingerprint=$(compose logs --no-log-prefix rootwell | grep -A1 'fingerprint is' | tail -n 1 | tr -d ' \r')
# The address the person's SSH session reached this server at: sudo drops
# SSH_CONNECTION, but sudo's own environment, this script's parent, keeps it.
# Then the address of the default route, then the name.
reached() {
  # shellcheck disable=SC2046,SC2086 # client, its port, server, its port: split on purpose
  set -- ${SSH_CONNECTION:-} $(tr '\0' '\n' <"/proc/${PPID}/environ" 2>/dev/null | sed -n 's/^SSH_CONNECTION=//p')
  if [ $# -ge 4 ]; then printf '%s\n' "$3"; return; fi
  ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p'
}
address=$(reached)
[ -n "${address}" ] || address=$(hostname)
newlink="cd ${etc} && sudo docker compose stop rootwell && sudo docker compose run --rm maintenance setup-code /data /key/instance.key; sudo docker compose up -d rootwell"

cat <<EOF

Rootwell ${version} runs, on port 4180 of this server's loopback only.
Its settings are in ${etc}, and its commands run there:
  cd ${etc} && sudo docker compose ...
EOF
if command -v sshd >/dev/null 2>&1 && sshd -T 2>/dev/null | grep -qix 'allowtcpforwarding no'; then
  cat <<EOF

This server's SSH refuses forwarding. To allow this one address only:
  printf 'AllowTcpForwarding local\nPermitOpen 127.0.0.1:4180\n' | sudo tee /etc/ssh/sshd_config.d/00-0-rootwell.conf
  sudo sshd -t && sudo systemctl reload ssh
EOF
fi
cat <<EOF

To start, on your own computer:

1. Open a terminal and connect with this line. Keep that window open while
   you use Rootwell:

     ssh -L 4180:127.0.0.1:4180 ${SUDO_USER:-you}@${address}

2. Browsers warn about Rootwell's pages until they trust its own
   certificate authority. Download https://localhost:4180/rootwell-ca.pem,
   check that its fingerprint is this one (compare it; nothing to type)

     ${fingerprint}

   and trust it (docs/RECOVERY.md).

3. Open the setup link, the last line below, in your browser and choose a
   name and a password. No link, or it ran out? This line, on this server,
   makes a new one:

     ${newlink}

EOF
# The link is made last: the vault is closed to it while Rootwell runs.
compose stop rootwell >/dev/null 2>&1
compose run --rm maintenance setup-code /data /key/instance.key \
  || printf '\nThe setup link was not made. Make one with the line in step 3.\n'
compose up -d rootwell >/dev/null 2>&1
started || stopped "Rootwell did not start again; see: cd ${etc} && sudo docker compose logs rootwell"
