#!/bin/sh
# Installs or upgrades Rootwell on a Linux server, in Docker. Run as root, in
# the folder the install lines of docs/install.md downloaded and checked the
# release into: it takes docker-compose.yml from there. It comes in each
# release on the signed list (ADR 0094).
#
# First install, and upgrade (keeps the vault, the key and the settings):
#   sh install.sh --version=vX.Y.Z
#
# Going back to the release the last upgrade left, on the copy of the vault
# that upgrade made:
#   sh install.sh --back
#
# Optional:
#   --image=FILE  the release's rootwell-image_vX.Y.Z.tar, checked by the same
#                 lines, for a server that should not reach ghcr.io. With
#                 --back, the image of the release it goes back to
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
# Going back restores that copy into a new data directory and starts the
# release from before on it; the newer release's vault stays where it is.
# Run again with the release a server runs, it starts it again, and prints
# the setup link if no account was made yet. Stopped anywhere, by a lost
# connection say, the same line run again finishes what it began, or says what
# stands in its way.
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

version='' image='' back=no
for argument in "$@"; do
  case "${argument}" in
    --back) back=yes ;;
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
# And only whole, in their shortest form: with a / at its end, a directory's
# parent is found inside it, and going back would restore into the very
# directory it then says to remove.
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
    value ~ /\/$|\/\/|\/\.\.?(\/|$)/ { said = "line " NR " does not give " name " in its shortest form, without //, /./, /../ or a / at its end"; exit }
    seen[name]++ { said = "line " NR " names " name " again"; exit }
    { named++ }
    END {
      if (said == "" && named != 3) said = "it does not name its three directories"
      if (said != "") print said
    }' "${etc}/.env"
}
setting() { sed -n "s/^$1=//p" "${etc}/.env"; }

# Everything Docker Compose mounts into a service, by its own account of it,
# $1: the place in the container and what is there, a line each, in order.
# What it mounts without saying from where, or where to, counts too, and so
# does the way to Docker itself.
mounted() {
  printf '%s\n' "$1" | awk '
    { sub(/^ */, ""); sub(/,$/, "") }
    /^\]$/ { other = "" }
    other != "" { print other " " $0 }
    /^"(tmpfs|volumes_from)": \[$/ { other = substr($0, 2, index($0, ":") - 3) }
    /^"use_api_socket": true$/ { print "use_api_socket" }
    /^"target": ".*"$/ { print substr($0, 12, length($0) - 12) " " source; source = "" }
    source != "" { print "somewhere " source }
    { source = "" }
    /^"source": ".*"$/ { source = substr($0, 12, length($0) - 12) }' | LC_ALL=C sort
}

# The image the installation's compose file starts, by its digest.
starts() { sed -n 's/^[[:space:]]*image:.*@\(sha256:[0-9a-f]*\).*$/\1/p' "${etc}/docker-compose.yml" 2>/dev/null | sort -u; }
# True when this server went back to $1: that gave $1 a data directory of its
# own. An upgrade from there keeps the directory, and runs another release.
gone_back_to() {
  case "$(setting ROOTWELL_DATA_DIR 2>/dev/null)" in */"data-$1" | */"data-$1"-[0-9]*) return 0 ;; esac
  return 1
}
# True when what this server starts is release $1, by the compose file an
# upgrade kept of it.
starts_kept() {
  now=$(starts)
  file="${etc}/docker-compose-$1.yml"
  [ -n "${now}" ] && test -f "${file}" && grep -qF -- "${now}" "${file}"
}
# The release this server runs. Going back puts its directory in place first,
# then the older release's compose file, and its name in the release file last.
# Stopped before that last step, the first two say which release it is.
runs() {
  for file in "${etc}"/docker-compose-v*.yml; do
    name=${file##*/docker-compose-}
    name=${name%.yml}
    is_release "${name}" && gone_back_to "${name}" && starts_kept "${name}" || continue
    printf '%s\n' "${name}"
    return
  done
  ! test -f "${etc}/release" || cat "${etc}/release"
}
# True when an upgrade from $1 put its compose file in place and stopped
# there: the release file still names $1, whose own compose file is kept.
half_way() { test -f "${etc}/docker-compose-$1.yml" && ! starts_kept "$1"; }
# The release the last upgrade left: the newest before $1 whose compose file
# is still in the installation. Nothing when there is none.
kept() {
  newest=''
  for file in "${etc}"/docker-compose-v*.yml; do
    test -f "${file}" || continue
    name=${file##*/docker-compose-}
    name=${name%.yml}
    is_release "${name}" && older "${name}" "$1" || continue
    if [ -z "${newest}" ] || older "${newest}" "${name}"; then newest=${name}; fi
  done
  printf '%s\n' "${newest}"
}

# The installation's files change together. Each new one is written beside the
# one it replaces first, which is what needs room; then swap puts them in
# place, one rename each. So a full disk stops this before anything changed.
beside() { cat >"${etc}/$1.new" && sync "${etc}/$1.new"; }
swap() { for name in "$@"; do mv -- "${etc}/${name}.new" "${etc}/${name}"; done; }

# --- Checks -----------------------------------------------------------------
test "$(id -u)" = 0 || refuse 'run as root: sudo sh install.sh ...'
case "$(uname -sm)" in
  'Linux x86_64' | 'Linux aarch64') ;;
  *) refuse 'Linux on x86-64 or arm64 only' ;;
esac
if [ "${back}" = yes ]; then
  [ -z "${version}" ] || refuse 'give --back alone: it goes back to the release the last upgrade left'
else
  is_release "${version}" \
    || refuse 'give --version=vX.Y.Z (or vX.Y.Z-rcN), the release these files came from'
fi
for tool in sed awk grep tar cp mv sync install mktemp systemctl date realpath flock; do
  command -v "${tool}" >/dev/null 2>&1 || refuse "missing ${tool}"
done
realpath -m -- / >/dev/null 2>&1 || refuse 'realpath does not take -m: install GNU coreutils'
# One run at a time: a second one would change the files this one has read,
# while it waits for an image, and copy a vault as another release left it.
# What a run killed meanwhile left working holds the lock until it is done.
exec 9>/run/rootwell-install.lock
flock -w 10 9 || refuse 'this script is running on this server already: wait until that run ends, then run this again'

# The release's files, copied where only root reaches before any of them is
# looked at. The folder they came in is the person's, and open to every
# program that runs as them; Docker and the image can take minutes to arrive.
# What is checked here is what is used then (ADR 0109). Going back takes the
# compose file the upgrade kept in the installation instead.
from=docker-compose.yml
if [ "${back}" = yes ]; then
  left=$(runs)
  is_release "${left}" || refuse "${etc}/release does not say which release this server runs, so there is nothing to go back from"
  ! half_way "${left}" || refuse "an upgrade from ${left} was stopped half way: run its lines again first, then this"
  if gone_back_to "${left}"; then
    # Going back reaches one release. This server went back to this one
    # already, whatever an upgrade before it left here, so only the start may
    # be left to do.
    version=${left} from="${etc}/docker-compose.yml" back=went
  else
    version=$(kept "${left}")
    [ -n "${version}" ] || refuse "this server runs ${left}, and no upgrade left an earlier release here to go back to"
    from="${etc}/docker-compose-${version}.yml"
  fi
fi
test -f "${from}" || refuse 'run it in the folder that holds the checked docker-compose.yml'
[ -z "${image}" ] || test -f "${image}" || refuse "${image} is not a file"
work=$(mktemp -d /var/tmp/rootwell-install.XXXXXXXXXX) || refuse 'no private folder could be made in /var/tmp'
trap 'rm -rf -- "${work}"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
release_compose="${work}/docker-compose.yml"
release_image="${work}/image.tar"
cp -- "${from}" "${release_compose}" || refuse "${from} could not be copied into /var/tmp"
[ -z "${image}" ] || cp -- "${image}" "${release_image}" \
  || refuse "${image} could not be copied into /var/tmp: make room there, then run this again"

# The compose file starts one image, by digest, and builds nothing.
images=$(sed -n 's/^[[:space:]]*image:[[:space:]]*//p' "${release_compose}" | sort -u)
if [ "$(printf '%s\n' "${images}" | grep -c .)" != 1 ] \
  || ! printf '%s\n' "${images}" | grep -Eqx "${repository}@sha256:[0-9a-f]{64}" \
  || grep -Eq '^[[:space:]]*build:' "${release_compose}"; then
  refuse "${from} does not start the Rootwell image by its digest"
fi
ref="${images}"
digest="${ref#*@}"
test "${digest}" != sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  || refuse "${from} is the repository's template, not a release's"

# The image file is the release's, and holds the image the compose file names.
if [ -n "${image}" ]; then
  index=$(tar -xOf "${release_image}" index.json 2>/dev/null) || refuse "${image} is not an image archive"
  printf '%s\n' "${index}" | grep -qF "\"digest\":\"${digest}\"" \
    || refuse "${image} does not hold the image ${from} starts"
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
  current=$(runs)
  if [ -n "${current}" ] && ! is_release "${current}"; then
    refuse "${etc}/release names ${current}, which is not a release this script can place in order: write there the release this server runs, then run this again"
  fi
  grep -qF "${ref}" "${etc}/docker-compose.yml" && same=yes
fi
if [ "${back}" = yes ]; then
  [ "${upgrade}" = yes ] || refuse "${data} holds no vault, so there is nothing to go back from"
  for part in "${backup}"/rootwell-before-v*.db.part; do
    ! test -e "${part}" || refuse "an upgrade was stopped half way and left ${part}: run its lines again first, then this"
  done
  copy="${backup}/rootwell-before-${left}.db"
  test -f "${copy}" || refuse "the copy the upgrade to ${left} made, ${copy}, is not there any more, so ${version} has no vault to go back to. A backup from the Installation page made under ${version} can be restored instead (docs/CONTAINER-RECOVERY.md)"
  # A new directory each time, beside the one in use: restore writes only into
  # an empty one, and one that is there already may hold a vault.
  fresh="${data%/*}/data-${version}" number=2
  while test -e "${fresh}" || test -L "${fresh}"; do
    fresh="${data%/*}/data-${version}-${number}"
    number=$((number + 1))
  done
  realfresh=$(realpath -m -- "${fresh}")
  if within "${realkey}" "${realfresh}" || within "${realfresh}" "${realkey}"; then
    refuse "the key directory ${keydir} and ${fresh}, where the vault would go, overlap where their links lead: keep the key apart, so a copy of the data never carries it"
  fi
elif [ "${same}" = yes ]; then
  :
elif [ "${upgrade}" = yes ]; then
  [ -z "${current}" ] || ! half_way "${current}" || refuse "an upgrade from ${current} was stopped half way: run its lines again first, then these"
  [ -n "${current}" ] || refuse "${etc}/release does not say which release this server runs, so an older one could open its vault: write it there (echo vX.Y.Z | sudo tee ${etc}/release), then run this again"
  if older "${version}" "${current}"; then
    refuse "this server runs ${current}, newer than ${version}. An older release must not open a vault a newer one has opened: go back from the copy the upgrade made (docs/install.md, Going back)"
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
# script would not copy before an upgrade, or would not see at all. So each
# service has exactly its directories, and nothing beside or inside them.
for other in compose.yaml compose.yml; do
  ! test -e "${etc}/${other}" || refuse "${etc}/${other} is there, and Docker Compose takes it in place of the release's docker-compose.yml: move what it changes to docker-compose.override.yml, and remove it"
done
if [ -z "${packages}" ] && test -f "${etc}/docker-compose.yml"; then
  for service in rootwell maintenance; do
    config=$(compose --profile maintenance config --format json "${service}" 2>/dev/null) \
      || refuse "Docker Compose cannot read the files in ${etc}; see: cd ${etc} && sudo docker compose config"
    wanted=$(printf '/data %s\n/key %s' "${data}" "${keydir}")
    [ "${service}" = rootwell ] || wanted=$(printf '/backup %s\n%s' "${backup}" "${wanted}")
    [ "$(mounted "${config}")" = "${wanted}" ] \
      || refuse "Docker Compose gives the service ${service} other directories than ${etc}/.env names: name each there, and mount nothing more in an override. See: cd ${etc} && sudo docker compose --profile maintenance config ${service}"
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

# The release's image, unless Docker has it already.
fetch_image() {
  if docker image inspect "${ref}" >/dev/null 2>&1; then
    :
  elif [ -n "${image}" ]; then
    say "Loading the image from ${image}"
    docker load -q -i "${release_image}" >/dev/null || stopped "Docker could not load ${image}; nothing of Rootwell's was changed"
    rm -f -- "${release_image}"
  else
    say "Pulling ${ref}"
    docker pull -q "${ref}" >/dev/null || stopped "the image could not be pulled from ghcr.io; nothing of Rootwell's was changed. A server that cannot reach it takes the image file of ${version} instead, with --image=FILE (docs/install.md, Without a registry)"
  fi
  # --version is typed. The image says itself which release it is, in the part
  # its digest covers: a wrong number would be written down as the release this
  # server runs, and the next upgrade placed after it.
  is=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "${ref}" 2>/dev/null) \
    || stopped "Docker does not find ${ref}; nothing of Rootwell's was changed"
  [ "${is}" = "${version}" ] || stopped "${from} here starts ${is:-an image that names no release}, not ${version}; nothing of Rootwell's was changed. Run the line again in the folder of the release you mean"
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

# The vaults beside the one in use, such as those going back left, each with
# the line that removes it. Never the one in use, by where the paths lead. A
# link would go alone, and a directory that holds one in use would take it
# along: of these only the vault is named. A name that is not plain gets no
# line: pasted, it would remove something else.
other_vaults() {
  told=''
  live=$(setting ROOTWELL_DATA_DIR)
  for other in "$@" "${live%/*}"/data*; do
    test -f "${other}/rootwell.db" || continue
    real=$(realpath -m -- "${other}")
    [ "${real}" != "$(realpath -m -- "${live}")" ] || continue
    case "${other}${real}" in
      *[!A-Za-z0-9._/-]*)
        say "Another directory beside ${live} holds a vault too, under a name this script writes no line for. Look at it yourself"
        continue ;;
    esac
    case " ${told} " in *" ${real} "*) continue ;; esac
    told="${told} ${real}"
    line="sudo rm -rf ${other}"
    ! test -L "${other}" || line="sudo rm ${real}/rootwell.db"
    for used in "${live}" "$(setting ROOTWELL_KEY_DIR)" "$(setting ROOTWELL_BACKUP_DIR)"; do
      ! within "$(realpath -m -- "${used}")" "${real}" || line="sudo rm ${real}/rootwell.db"
    done
    say "${other} still holds a vault, with every key in it, that this server does not use now. Once you are sure you do not need it, remove it: ${line}"
  done
}
# What an upgrade leaves when it is done: its own copy of the vault, and the
# compose file of the release it left, $1; going back starts from these. An
# earlier copy holds the vault as it was then, with every key deleted since
# (ADR 0104). Only Rootwell's own files go, never a link, nor another file.
tidy() {
  remove_unused_images
  for old in "${backup}"/rootwell-before-v*.db "${backup}"/rootwell-before-v*.db.part "${etc}"/docker-compose-v*.yml; do
    test -f "${old}" && ! test -L "${old}" || continue
    was=${old##*/} stays=${version}
    case "${was}" in docker-compose-*) stays=$1 ;; esac
    was=${was#rootwell-before-}
    was=${was#docker-compose-}
    was=${was%.part}
    was=${was%.db}
    was=${was%.yml}
    is_release "${was}" && [ "${was}" != "${stays}" ] || continue
    rm -f -- "${old}"
    case "${old}" in "${backup}"/*) say "Removed ${old}, the copy an earlier upgrade made" ;; esac
  done
}
the_copy() { say "The copy from before, ${copy}, holds every key the vault held, also those you delete from now on. Once ${version} runs well, remove it: sudo rm ${copy}"; }

# The release this server runs, started again: with what .env and an
# override say now, and checked by its own lines. A first install stopped
# before the setup link ends here, so it is printed now.
if [ "${same}" = yes ] && [ "${back}" != yes ]; then
  # Its image may be gone, as after a docker image prune -a on such a Docker.
  fetch_image
  # An upgrade to this release stopped after its compose file was in place
  # left the release before in the file, after which the next one would be
  # placed wrongly, and its whole copy of the vault without its last name. A
  # copy for another release is one of an upgrade that changed nothing.
  if [ "$(cat "${etc}/release" 2>/dev/null)" != "${version}" ]; then
    printf '%s\n' "${version}" | beside release || stopped "${etc}/release could not be written, so nothing was changed: make room in ${etc}, then run this again"
    swap release
  fi
  for part in "${backup}"/rootwell-before-v*.db.part; do
    test -f "${part}" && ! test -L "${part}" || continue
    if [ "${part}" = "${backup}/rootwell-before-${version}.db.part" ]; then mv -- "${part}" "${part%.part}"; else rm -f -- "${part}"; fi
  done
  if [ "${back}" = went ]; then
    say "This server went back to ${version} already; starting it again"
  else
    say "This server runs ${version} already; starting it again"
  fi
  compose stop rootwell >/dev/null 2>&1 || true
  start
  started || stopped "Rootwell ${version} did not start; see: cd ${etc} && sudo docker compose logs rootwell"
  other_vaults
  # An upgrade to this release whose copy is still there may have been stopped
  # before it was done: what it leaves is put in order here.
  copy="${backup}/rootwell-before-${version}.db"
  if test -f "${copy}" && ! gone_back_to "${version}"; then
    tidy "$(kept "${version}")"
    the_copy
  fi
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

# What was stopped starts again when a step fails before anything changed: $1
# says what failed, $2 what to do before running this again.
again() {
  rm -f -- "${etc}/.env.new" "${etc}/docker-compose.yml.new" "${etc}/docker-compose-${current}.yml.new" "${etc}/release.new"
  if start && started; then
    stopped "$1, so nothing changed and Rootwell ${current} runs again. $2, then run this again"
  fi
  stopped "$1, so nothing changed, but Rootwell did not start again; see: cd ${etc} && sudo docker compose logs rootwell"
}

if [ "${back}" = yes ]; then
  say "Stopping Rootwell ${left}"
  compose stop rootwell
  say "Restoring ${copy}, the vault from before the upgrade to ${left}, into ${fresh}"
  # By the release that made that vault, with its own compose file and the
  # installation's override, the first name Compose itself would take. The
  # key file is there, so it asks for nothing.
  set -- -f "docker-compose-${version}.yml"
  for override in compose.override.yml compose.override.yaml docker-compose.override.yml docker-compose.override.yaml; do
    ! test -f "${etc}/${override}" || { set -- "$@" -f "${override}"; break; }
  done
  if ! { install -d -m 0700 "${fresh}" && chown --reference="${data}/." "${fresh}" &&
    (cd "${etc}" && ROOTWELL_DATA_DIR="${fresh}" docker compose "$@" \
      run --rm -T maintenance restore "/backup/${copy##*/}" /data /key/instance.key) </dev/null; }; then
    rm -rf -- "${fresh}"
    again "the copy could not be restored" "If restore gives no other reason above, make room in ${data%/*}"
  fi
  if ! { cp -p "${etc}/.env" "${etc}/.env.new" &&
    sed "s|^ROOTWELL_DATA_DIR=.*|ROOTWELL_DATA_DIR=${fresh}|" "${etc}/.env" | beside .env &&
    beside docker-compose.yml <"${release_compose}" && printf '%s\n' "${version}" | beside release; }; then
    rm -rf -- "${fresh}"
    again "${etc} could not be written" "Make room there"
  fi
  # The directory first: stopped in between, the newer release may start on
  # the restored vault, but never the older one on a vault a newer one opened.
  swap .env docker-compose.yml release
  say "Starting Rootwell ${version}"
  start
  started || stopped "Rootwell ${version} did not start on the restored vault; see: cd ${etc} && sudo docker compose logs rootwell"
  say "Rootwell ${version} runs, on the vault as it was before the upgrade to ${left}. Everyone signs in again: sessions live in memory."
  other_vaults "${data}"
  exit 0
fi

if [ "${upgrade}" = yes ]; then
  copy="${backup}/rootwell-before-${version}.db"
  say "Stopping Rootwell ${current}"
  compose stop rootwell
  say "Copying the vault to ${copy}"
  # The copy gets its last name at the very end, once the new release's
  # compose file is in place. So a copy without it says that an upgrade was
  # stopped half way: one beside the old compose file is made again, one
  # beside the new one is whole.
  if ! { cp -a "${data}/rootwell.db" "${copy}.part" && sync "${copy}.part"; }; then
    rm -f -- "${copy}.part"
    again "the vault could not be copied to ${backup}" "Make room there"
  fi
  # The compose file of the release this server leaves is what going back starts again.
  if ! { beside "docker-compose-${current}.yml" <"${etc}/docker-compose.yml" &&
    beside docker-compose.yml <"${release_compose}" && printf '%s\n' "${version}" | beside release; }; then
    rm -f -- "${copy}.part"
    again "${etc} could not be written" "Make room there"
  fi
  swap "docker-compose-${current}.yml" docker-compose.yml release
  mv -- "${copy}.part" "${copy}"
  say "Starting Rootwell ${version}"
  start
  started || stopped "Rootwell ${version} did not start on the vault. To go back to ${current}, on the copy from before (${copy}): sudo sh install.sh --back"
  tidy "${current}"
  since_start | grep -A1 'fingerprint is'
  say "Rootwell ${version} runs. Everyone signs in again: sessions live in memory."
  the_copy
  exit 0
fi

say "Making ${data}, ${keydir} and ${backup}, private to user ${uid}"
install -d -m 0755 "${etc}" "${srv}"
install -d -m 0700 -o "${uid}" -g "${uid}" "${data}" "${keydir}" "${backup}"
if ! { printf '%s\n' "ROOTWELL_UID=${uid}" "ROOTWELL_GID=${uid}" "ROOTWELL_DATA_DIR=${data}" \
  "ROOTWELL_KEY_DIR=${keydir}" "ROOTWELL_BACKUP_DIR=${backup}" | beside .env &&
  beside docker-compose.yml <"${release_compose}" && printf '%s\n' "${version}" | beside release; }; then
  rm -f -- "${etc}/.env.new" "${etc}/docker-compose.yml.new" "${etc}/release.new"
  stopped "${etc} could not be written, so nothing was installed: make room there, then run this again"
fi
# The settings first: without them Docker Compose does not read the compose
# file, and this run again would stop at that.
swap .env docker-compose.yml release

say 'Making the vault. Write its recovery code down, keep it away from this server, then type SAVED.'
compose run --rm maintenance init /data /key/instance.key --no-setup-code \
  || stopped 'the vault was not made. Run the same command again to start over'

say "Starting Rootwell ${version}"
start
started || stopped "Rootwell did not start; see: cd ${etc} && sudo docker compose logs rootwell"
finish
exit 0
}
