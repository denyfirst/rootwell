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
# the new release on it; only the last upgrade's copy is kept (ADR 0104).
# Run again with the release a server runs, it starts it again, and prints
# the setup link if no account was made yet.
#
# Every check runs before the first change. The recovery code and the setup
# link go to a terminal only.
#
# sh reads a script piece by piece while it runs. From the next line to the
# last, this one is a single group, which sh reads whole before it runs any
# of it: a file changed during a long download changes nothing here (ADR 0109).
{
set -eu
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
# Docker Compose believes the environment before .env. The settings are the
# ones .env holds, here as for a person who runs docker compose with sudo.
unset ROOTWELL_UID ROOTWELL_GID ROOTWELL_DATA_DIR ROOTWELL_KEY_DIR ROOTWELL_BACKUP_DIR
unset COMPOSE_FILE COMPOSE_PATH_SEPARATOR COMPOSE_ENV_FILES COMPOSE_DISABLE_ENV_FILE
unset COMPOSE_PROJECT_NAME COMPOSE_PROFILES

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

# The installation's .env, read without running it, and as Docker Compose
# reads it. Compose takes a line in many forms: quoted, also over several
# lines, with a comment or spaces after the value, with export, with a colon,
# with $X in it. A reading that differs on one of them finds no vault where
# there is one. So the directories count only in the one form that reads the
# same everywhere, and this says what is in another; nothing when all is well.
settings_problem() {
  LC_ALL=C awk '
    /^[ \t\r]*(#|$)/ { next }
    !/^[A-Za-z_][A-Za-z0-9_]*=[^"\047\r]*$/ { said = "line " NR " is not NAME=value, without quotes"; exit }
    {
      name = substr($0, 1, index($0, "=") - 1)
      value = substr($0, index($0, "=") + 1)
    }
    name == "COMPOSE_FILE" { said = "line " NR " names other compose files than docker-compose.yml and docker-compose.override.yml"; exit }
    name !~ /^ROOTWELL_(DATA|KEY|BACKUP)_DIR$/ { next }
    value !~ /^\/[A-Za-z0-9._\/-]*$/ { said = "line " NR " does not give " name " as a plain path"; exit }
    seen[name]++ { said = "line " NR " names " name " again"; exit }
    { named++ }
    END {
      if (said == "" && named != 3) said = "it does not name its three directories"
      if (said != "") print said
    }' "${etc}/.env"
}
setting() { sed -n "s/^$1=//p" "${etc}/.env"; }

# Where Docker Compose mounts directory $1 of the containers from, by its own
# account of the installation's files, $2. Both services, each place once.
mounted() {
  printf '%s\n' "$2" | awk -v target="\"target\": \"$1\"" '
    { sub(/^ */, ""); sub(/,$/, "") }
    $0 == target { print source }
    { source = "" }
    /^"source": ".*"$/ { source = substr($0, 12, length($0) - 12) }' | sort -u
}

# --- Checks -----------------------------------------------------------------
test "$(id -u)" = 0 || refuse 'run as root: sudo sh install.sh ...'
case "$(uname -sm)" in
  'Linux x86_64' | 'Linux aarch64') ;;
  *) refuse 'Linux on x86-64 or arm64 only' ;;
esac
is_release "${version}" \
  || refuse 'give --version=vX.Y.Z (or vX.Y.Z-rcN), the release these files came from'
for tool in sed awk grep tar cp install mktemp systemctl date realpath; do
  command -v "${tool}" >/dev/null 2>&1 || refuse "missing ${tool}"
done
realpath -m -- / >/dev/null 2>&1 || refuse 'realpath does not take -m: install GNU coreutils'

# The release's files, copied where only root reaches before any of them is
# looked at. The folder they came in is the person's, and open to every
# program that runs as them; Docker and the image can take minutes to arrive.
# What is checked here is what is used then (ADR 0109).
test -f docker-compose.yml || refuse 'run it in the folder that holds the checked docker-compose.yml'
[ -z "${image}" ] || test -f "${image}" || refuse "${image} is not a file"
work=$(mktemp -d /var/tmp/rootwell-install.XXXXXXXXXX) || refuse 'no private folder could be made in /var/tmp'
trap 'rm -rf -- "${work}"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
release_compose="${work}/docker-compose.yml"
release_image="${work}/image.tar"
cp -- docker-compose.yml "${release_compose}" || refuse 'docker-compose.yml could not be copied into /var/tmp'
[ -z "${image}" ] || cp -- "${image}" "${release_image}" \
  || refuse "${image} could not be copied into /var/tmp: make room there, then run this again"

# The compose file starts one image, by digest, and builds nothing.
images=$(sed -n 's/^[[:space:]]*image:[[:space:]]*//p' "${release_compose}" | sort -u)
if [ "$(printf '%s\n' "${images}" | grep -c .)" != 1 ] \
  || ! printf '%s\n' "${images}" | grep -Eqx "${repository}@sha256:[0-9a-f]{64}" \
  || grep -Eq '^[[:space:]]*build:' "${release_compose}"; then
  refuse "docker-compose.yml does not start the Rootwell image by its digest"
fi
ref="${images}"
digest="${ref#*@}"
test "${digest}" != sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  || refuse "docker-compose.yml is the repository's template, not a release's"

# The image file is the release's, and holds the image the compose file names.
if [ -n "${image}" ]; then
  index=$(tar -xOf "${release_image}" index.json 2>/dev/null) || refuse "${image} is not an image archive"
  printf '%s\n' "${index}" | grep -qF "\"digest\":\"${digest}\"" \
    || refuse "${image} does not hold the image docker-compose.yml starts"
  printf '%s\n' "${index}" | grep -qF "\"io.containerd.image.name\":\"${repository}:${version}\"" \
    || refuse "${image} is not the image of ${version}"
fi

# What this server has already. The vault and its key decide.
upgrade=no
if test -f "${etc}/.env"; then
  problem=$(settings_problem) || refuse "${etc}/.env could not be read"
  [ -z "${problem}" ] || refuse "${etc}/.env: ${problem}. Docker Compose and this script have to read the same directories there: write each once, on a line of its own, as ROOTWELL_DATA_DIR=${srv}/data, with letters, digits and / . _ - only, and nothing after it"
  data=$(setting ROOTWELL_DATA_DIR)
  keydir=$(setting ROOTWELL_KEY_DIR)
  backup=$(setting ROOTWELL_BACKUP_DIR)
else
  data="${srv}/data" keydir="${etc}/key" backup="${srv}/backup"
fi
# The key stays apart from the vault and its copies, by where the paths
# really lead, through every link (realpath -m, also for parts not made yet):
# no copy of the data or of the backups may carry the key that opens them.
within() { # true when real path $1 is real path $2 or lies inside it
  case "$1/" in "$2"/*) return 0 ;; esac
  return 1
}
realdata=$(realpath -m -- "${data}")
realkey=$(realpath -m -- "${keydir}")
realbackup=$(realpath -m -- "${backup}")
for dir in "${realdata}" "${realkey}" "${realbackup}"; do
  test "${dir}" != / || refuse "the data, key and backup directories must not be / itself"
done
if within "${realkey}" "${realdata}" || within "${realdata}" "${realkey}"; then
  refuse "the key directory ${keydir} and the data directory ${data} overlap where their links lead (${realkey} and ${realdata}): keep the key apart, so a copy of the data never carries it"
fi
if within "${realkey}" "${realbackup}" || within "${realbackup}" "${realkey}"; then
  refuse "the key directory ${keydir} and the backup directory ${backup} overlap where their links lead (${realkey} and ${realbackup}): keep the key apart, so a copy of the backups never carries it"
fi
if test -f "${data}/rootwell.db" && test -f "${keydir}/instance.key"; then
  test -f "${etc}/docker-compose.yml" || refuse "${data} holds a vault, but ${etc} has no docker-compose.yml"
  upgrade=yes
elif test -e "${data}/rootwell.db"; then
  refuse "${data} holds a vault without its key file ${keydir}/instance.key: rebuild the key from its recovery code first (docs/CONTAINER-RECOVERY.md, Lost key file)"
elif test -e "${keydir}/instance.key"; then
  refuse "${keydir}/instance.key is there, but ${data} holds no vault. If this server had one, keep that key: it opens the vault and its backups. Mount ${data} again, or restore a backup (docs/CONTAINER-RECOVERY.md). Only if an earlier init stopped half way, remove the key file, then run this again"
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
  [ -n "${current}" ] || refuse "${etc}/release does not say which release this server runs, so an older one could open its vault: write it there (echo vX.Y.Z | sudo tee ${etc}/release), then run this again"
  if older "${version}" "${current}"; then
    refuse "this server runs ${current}, newer than ${version}. An older release must not open a vault a newer one has opened: go back from the copy the upgrade made (docs/install.md, Going back)"
  fi
  if test -e "${backup}/rootwell-before-${version}.db"; then
    refuse "${backup}/rootwell-before-${version}.db is there already: this server was upgraded to ${version} before. Move that copy away, then run this again"
  fi
else
  # Making the vault asks for SAVED on the terminal, and shows the recovery
  # code there: never in a file or a pipe behind the command.
  { test -t 0 && test -t 1; } || refuse 'run it from a terminal, with nothing after it: making the vault shows a recovery code once, on the screen, and asks you to type SAVED'
  if command -v ss >/dev/null 2>&1 && ss -Hltn 'sport = :4180' | grep -q .; then
    refuse 'something on this server listens on port 4180 already, where Rootwell answers'
  fi
fi

# Docker keeps images in one of two stores. The older one, the usual one before
# Docker 29, does not load a release's image file, and would not find the image
# by the digest the compose file names (ADR 0110). Another store is another
# setting of Docker's, which hides what it holds now: the person's step.
containerd_store() {
  docker info --format '{{json .DriverStatus}}' 2>/dev/null | grep -qF '"io.containerd.snapshotter.v1"'
}
older_store='keeps images in its older store, which cannot load an image file. docs/install.md, Without a registry, has the setting that changes this, and what comes before it; then run this again'

packages=''
if docker compose version >/dev/null 2>&1; then
  engine=$(docker version --format '{{.Server.Version}}' 2>/dev/null) \
    || refuse 'Docker is installed, but its service does not answer: start it (systemctl start docker), then run this again'
  test "${engine%%.*}" -ge 25 2>/dev/null || refuse "Docker ${engine} is older than 25, which loads and starts the image by its digest"
  [ -z "${image}" ] || containerd_store || refuse "Docker ${engine} ${older_store}"
else
  # shellcheck disable=SC1091 # the system's own file
  . /etc/os-release
  case "${ID:-}:${VERSION_ID:-}" in
    ubuntu:2[4-9].* | ubuntu:[3-9][0-9].*) packages='docker.io docker-compose-v2' ;;
    debian:1[3-9] | debian:[2-9][0-9]) packages='docker.io docker-cli docker-compose' ;;
    *) refuse "Docker with docker compose is missing, and this installs it only on Ubuntu 24.04 or later and Debian 13 or later. Install it as https://docs.docker.com/engine/install/ says, then run this again" ;;
  esac
  command -v apt-get >/dev/null 2>&1 || refuse 'missing apt-get'
  # Debian 13's own Docker is 26: the older store, unless its settings say so.
  if [ -n "${image}" ] && [ "${ID}:${VERSION_ID}" = debian:13 ] \
    && ! { test -f /etc/docker/daemon.json && tr -d '[:space:]' </etc/docker/daemon.json | grep -qF '"containerd-snapshotter":true'; }; then
    refuse "Debian 13's own Docker ${older_store}"
  fi
fi

# What Docker Compose makes of the installation's files, an override's
# included, against what .env says: a vault mounted from elsewhere is one this
# script would not copy before an upgrade, or would not see at all.
if [ -z "${packages}" ] && test -f "${etc}/docker-compose.yml"; then
  config=$(compose --profile maintenance config --format json 2>/dev/null) \
    || refuse "Docker Compose cannot read the files in ${etc}; see: cd ${etc} && sudo docker compose config"
  for mount in "/data ${data}" "/key ${keydir}" "/backup ${backup}"; do
    [ "$(mounted "${mount%% *}" "${config}")" = "${mount#* }" ] \
      || refuse "Docker Compose does not mount ${mount%% *} from ${mount#* }, which ${etc}/.env names: name each directory there, not in an override. See: cd ${etc} && sudo docker compose --profile maintenance config"
  done
  if [ "${upgrade}" = no ] && [ -n "$(compose ps -a -q rootwell 2>/dev/null)" ]; then
    refuse "Rootwell has run on this server, but ${data}, which ${etc}/.env names, holds no vault. Mount it again, or restore a backup (docs/CONTAINER-RECOVERY.md). To start over without it: cd ${etc} && sudo docker compose down, then run this again"
  fi
fi

# A start counts only by what the service writes after it begins: the lines
# of an earlier start stay in the container's log across a stop.
since=''
mark() { since=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ); }
since_start() { compose logs --no-log-prefix --since "${since}" rootwell 2>/dev/null; }
start() { mark && compose up -d rootwell; }
started() {
  # The service prints its authority's fingerprint once it answers, then,
  # while the vault has no account, that it has none.
  tries=0
  until since_start | grep -q 'fingerprint is'; do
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
no_account() { since_start | grep -q '^No account yet'; }

# What the person needs, in order, with the setup link last, where it is
# easy to find: the address they reach this server at, and the fingerprint
# of the authority Rootwell made on its first start. The link goes to a
# terminal only; elsewhere the line that makes one is printed instead.
finish() {
  fingerprint=$(since_start | grep -A1 'fingerprint is' | tail -n 1 | tr -d ' \r')
  address=$(reached)
  [ -n "${address}" ] || address=$(hostname)
  account=$(person)
  login=${account:+${account}@}${address}
  newlink="cd ${etc} && sudo docker compose stop rootwell && sudo docker compose run --rm maintenance setup-code /data /key/instance.key; sudo docker compose up -d rootwell"
  cat <<END

Rootwell ${version} runs, on port 4180 of this server's loopback only.
Its settings are in ${etc}, and its commands run there:
  cd ${etc} && sudo docker compose ...
END
  forwarding
  cat <<END

To start, on your own computer:

1. Open a terminal and connect with this line. Keep that window open while
   you use Rootwell:

     ssh -L 4180:127.0.0.1:4180 ${login}

2. Browsers warn about Rootwell's pages until they trust its own
   certificate authority. Download https://localhost:4180/rootwell-ca.pem,
   check that its fingerprint is this one (compare it; nothing to type)

     ${fingerprint}

   and trust it (docs/RECOVERY.md).

3. Open the setup link, the last line below, in your browser and choose a
   name and a password. No link, or it ran out? This line, on this server,
   makes a new one:

     ${newlink}

END
  if ! test -t 1; then
    printf 'The setup link is shown on a terminal only: run the line in step 3 there.\n'
    return
  fi
  # The link is made last: the vault is closed to it while Rootwell runs.
  compose stop rootwell >/dev/null 2>&1
  compose run --rm maintenance setup-code /data /key/instance.key \
    || printf '\nThe setup link was not made. Make one with the line in step 3.\n'
  start >/dev/null 2>&1
  started || stopped "Rootwell did not start again; see: cd ${etc} && sudo docker compose logs rootwell"
}
# The SSH connection this script runs in, as client, its port, server, its
# port: sudo drops SSH_CONNECTION, but sudo's own environment, this script's
# parent, keeps it. Addresses and ports only; nothing when there is none.
connection() {
  # shellcheck disable=SC2046,SC2086 # client, its port, server, its port: split on purpose
  set -- ${SSH_CONNECTION:-} $(tr '\0' '\n' 2>/dev/null <"/proc/${PPID}/environ" | sed -n 's/^SSH_CONNECTION=//p')
  [ $# -ge 4 ] || return 0
  case "$1 $2 $3 $4" in *[!0-9A-Fa-f.:\ ]*) return 0 ;; esac
  printf '%s %s %s %s\n' "$1" "$2" "$3" "$4"
}
# The address the person's SSH session reached this server at, then the
# address of the default route, then the name.
reached() {
  # shellcheck disable=SC2046 # four fields, split on purpose
  set -- $(connection)
  if [ $# -ge 4 ]; then printf '%s\n' "$3"; return; fi
  ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p'
}
# The account the person signs in to this server with: the one sudo was run
# from, else the terminal's login, else this one. A name goes into the lines
# to paste only if it is a plain account name.
person() {
  name=${SUDO_USER:-}
  [ -n "${name}" ] || name=$(logname 2>/dev/null) || name=''
  [ -n "${name}" ] || name=$(id -un)
  case "${name}" in ''|-*|*[!A-Za-z0-9._-]*) return 0 ;; esac
  printf '%s\n' "${name}"
}
# Whether this server's SSH lets the person's account forward to Rootwell's
# port, asked of sshd itself, with its Match blocks applied as for this
# connection. If not, the lines that allow that one account that one address
# (ADR 0105): what it may forward to already stays, and nothing else opens,
# for it or for any other account.
forwarding() {
  command -v sshd >/dev/null 2>&1 || return 0
  if [ -z "${account}" ]; then
    if sshd -T 2>/dev/null | grep -Eqix 'allowtcpforwarding (no|remote)|disableforwarding yes'; then
      printf '\nThis server'"'"'s SSH refuses forwarding: docs/install.md shows how to allow your account Rootwell'"'"'s port only.\n'
    fi
    return 0
  fi
  # shellcheck disable=SC2046 # four fields, split on purpose
  set -- $(connection)
  spec="user=${account},host=${1:-127.0.0.1},addr=${1:-127.0.0.1}"
  [ $# -lt 4 ] || spec="${spec},laddr=$3,lport=$4"
  config=$(sshd -T -C "${spec}" 2>/dev/null) || return 0
  tcp=$(printf '%s\n' "${config}" | sed -n 's/^allowtcpforwarding //p')
  open=$(printf '%s\n' "${config}" | sed -n 's/^permitopen //p')
  off=$(printf '%s\n' "${config}" | sed -n 's/^disableforwarding //p')
  case "${tcp}" in yes|all|local|remote|no) ;; *) return 0 ;; esac
  if [ "${off}" != yes ] && [ "${tcp}" != no ] && [ "${tcp}" != remote ]; then
    case " ${open} " in
      *' any '*|*' 127.0.0.1:4180 '*|*' 127.0.0.1:* '*|*' *:4180 '*|*' *:* '*) return 0 ;;
    esac
  fi
  # Nothing could be forwarded before: now this address only. Only remote
  # forwarding before: that stays, and this address joins it. Local
  # forwarding to other addresses before: they stay, and this one joins them.
  if [ "${off}" = yes ] || [ "${tcp}" = no ]; then
    tcp=local open=''
  elif [ "${tcp}" = remote ]; then
    tcp=yes open=''
  fi
  case " ${open} " in *' none '*) open='' ;; esac
  case "${open}" in *[!]A-Za-z0-9.:*[\ _-]*)
    printf '\nThis server'"'"'s SSH does not let %s forward to Rootwell'"'"'s port: docs/install.md shows how to allow it.\n' "${account}"
    return 0 ;;
  esac
  lines="Match User ${account}\n\tAllowTcpForwarding ${tcp}\n\tPermitOpen ${open:+${open} }127.0.0.1:4180\n"
  if [ "${off}" = yes ]; then
    lines="${lines}\tDisableForwarding no\n\tAllowAgentForwarding no\n\tAllowStreamLocalForwarding no\n\tX11Forwarding no\n"
  fi
  cat <<END

This server's SSH does not let ${account} forward to Rootwell's port. These
lines allow that account this one address and nothing more; every other
account stays as it is:
  printf '${lines}' | sudo tee /etc/ssh/sshd_config.d/00-0-rootwell-${account}.conf
  sudo sshd -t && sudo systemctl reload ssh
END
}

fetch_image() {
  if [ -n "${image}" ]; then
    say "Loading the image from ${image}"
    docker load -q -i "${release_image}" >/dev/null || stopped "Docker could not load ${image}; nothing of Rootwell's was changed"
    rm -f -- "${release_image}"
  else
    say "Pulling ${ref}"
    docker pull -q "${ref}" >/dev/null || stopped "the image could not be pulled from ghcr.io; nothing of Rootwell's was changed. A server that cannot reach it takes the image file instead (docs/install.md, Without a registry)"
  fi
  docker image inspect "${ref}" >/dev/null 2>&1 || stopped "Docker does not find ${ref}; nothing of Rootwell's was changed"
}
# Every Rootwell image no container uses, picked by the label each one
# carries, so no other image on the server is touched. Not with docker image
# prune: on Docker 25 and 26 with the containerd store, that removes the image
# of a running container too (ADR 0110). Without a sure answer on which images
# are in use, the one just started among them, none is removed.
remove_unused_images() {
  containers=$(docker ps -a -q --no-trunc) || return 0
  # shellcheck disable=SC2086 # the ids are words
  used=$(docker inspect --format '{{.Image}}' ${containers}) || return 0
  now=$(docker image inspect --format '{{.Id}}' "${ref}") || return 0
  printf '%s\n' "${used}" | grep -qxF -- "${now}" || return 0
  for id in $(docker image ls -a -q --no-trunc --filter "label=${label}" | sort -u); do
    printf '%s\n' "${used}" | grep -qxF -- "${id}" || docker image rm "${id}" >/dev/null 2>&1 || true
  done
}

# The release this server runs, started again: with what .env and an
# override say now, and checked by its own lines. A first install stopped
# before the setup link ends here, so it is printed now.
if [ "${same}" = yes ]; then
  # Its image may be gone, as after a docker image prune -a on such a Docker.
  docker image inspect "${ref}" >/dev/null 2>&1 || fetch_image
  # An upgrade stopped between the two leaves the release before in the file,
  # and the next one would be placed after the wrong release.
  [ "${current}" = "${version}" ] || printf '%s\n' "${version}" >"${etc}/release"
  say "This server runs ${version} already; starting it again"
  compose stop rootwell >/dev/null 2>&1 || true
  start
  started || stopped "Rootwell ${version} did not start; see: cd ${etc} && sudo docker compose logs rootwell"
  if no_account; then
    say 'No account was made yet'
    finish
  fi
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
  [ -z "${image}" ] || containerd_store || stopped "nothing of Rootwell's was changed. Docker was installed, but ${older_store}"
fi

# The image before anything of Rootwell's changes, so that a failed pull or
# load leaves the server as it was.
fetch_image

if [ "${upgrade}" = yes ]; then
  copy="${backup}/rootwell-before-${version}.db"
  say "Stopping Rootwell ${current}"
  compose stop rootwell
  say "Copying the vault to ${copy}"
  if ! cp -a "${data}/rootwell.db" "${copy}"; then
    # Nothing else changed yet: the release this server ran starts again.
    rm -f -- "${copy}"
    if start && started; then
      stopped "the vault could not be copied to ${backup}, so nothing changed and Rootwell ${current} runs again. Make room there, then run this again"
    fi
    stopped "the vault could not be copied to ${backup}, so nothing changed, but Rootwell did not start again; see: cd ${etc} && sudo docker compose logs rootwell"
  fi
  # The compose file of the release this server leaves, which going back starts again.
  cp "${etc}/docker-compose.yml" "${etc}/docker-compose-${current}.yml"
  install -m 0644 "${release_compose}" "${etc}/docker-compose.yml"
  printf '%s\n' "${version}" >"${etc}/release"
  say "Starting Rootwell ${version}"
  start
  started || stopped "Rootwell ${version} did not start on the vault; the copy from before is ${copy} (docs/install.md, Going back)"
  remove_unused_images
  # Only this upgrade's copy is kept: going back starts from it. An earlier
  # one holds the vault as it was then, with every key deleted since (ADR
  # 0104). Only Rootwell's own copies go, never a link, nor another file.
  for old in "${backup}"/rootwell-before-v*.db; do
    test -f "${old}" && ! test -L "${old}" || continue
    was=${old##*/}
    was=${was#rootwell-before-}
    was=${was%.db}
    is_release "${was}" && [ "${was}" != "${version}" ] || continue
    rm -f -- "${old}"
    say "Removed ${old}, the copy an earlier upgrade made"
  done
  since_start | grep -A1 'fingerprint is'
  say "Rootwell ${version} runs. Everyone signs in again: sessions live in memory."
  say "The copy from before, ${copy}, holds every key the vault held, also those you delete from now on. Once ${version} runs well, remove it: sudo rm ${copy}"
  exit 0
fi

say "Making ${data}, ${keydir} and ${backup}, private to user ${uid}"
install -d -m 0755 "${etc}" "${srv}"
install -d -m 0700 -o "${uid}" -g "${uid}" "${data}" "${keydir}" "${backup}"
install -m 0644 "${release_compose}" "${etc}/docker-compose.yml"
printf '%s\n' "ROOTWELL_UID=${uid}" "ROOTWELL_GID=${uid}" "ROOTWELL_DATA_DIR=${data}" \
  "ROOTWELL_KEY_DIR=${keydir}" "ROOTWELL_BACKUP_DIR=${backup}" >"${etc}/.env"
printf '%s\n' "${version}" >"${etc}/release"

say 'Making the vault. Write its recovery code down, keep it away from this server, then type SAVED.'
compose run --rm maintenance init /data /key/instance.key --no-setup-code \
  || stopped 'the vault was not made. Run the same command again to start over'

say "Starting Rootwell ${version}"
start
started || stopped "Rootwell did not start; see: cd ${etc} && sudo docker compose logs rootwell"
finish
exit 0
}
