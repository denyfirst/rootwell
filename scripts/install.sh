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
#   - starts Rootwell;
#   - puts rootwell-deliver, which can keep the certificates of this server's
#     programs up to date, in /usr/local/sbin; it does nothing until you say so;
#   - where this server's SSH does not let you through to it, asks whether to
#     allow your account that one port, and changes nothing without a yes;
#   - prints how to open it: the SSH line with this server's address and port,
#     its authority's fingerprint and, last, the setup link for the first
#     account.
# An upgrade copies the vault into the backup directory first, then starts
# the new release on it; only the last upgrade's copy is kept (ADR 0104).
# Going back restores that copy into a new data directory and starts the
# release from before on it; the newer release's vault stays where it is.
# Run again with the release a server runs, it starts it again, and prints
# the setup link if no account was made yet. Stopped anywhere, by a lost
# connection say, the same line run again finishes what it began, or says what
# stands in its way: /etc/rootwell/last-step says what was begun.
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
say() { printf '%s==>%s %s\n' "${strong}" "${plain}" "$1"; }

# What a person has to do stands apart from what the installation says on its
# way: a heading between two lines, then numbered steps that begin with where
# each is done. The lines and the numbers do that alone; colour only helps, on a
# terminal that has it, unless NO_COLOR asks for none: green is what a person
# runs or opens, bold what they compare. rootwelld marks the recovery code and the
# setup link the same way, and is told where there is to be no colour.
# Sudo drops NO_COLOR, but its own environment, this script's parent, keeps it.
of_parent() { tr '\0' '\n' 2>/dev/null <"/proc/${PPID}/environ" | sed -n "s/^$1=//p"; }
strong='' run='' exact='' plain='' unmarked='-e NO_COLOR=1'
if test -t 1 && [ -z "${NO_COLOR:-}" ] && [ -z "$(of_parent NO_COLOR)" ] && [ "${TERM:-dumb}" != dumb ]; then
  strong=$(printf '\033[1;36m') run=$(printf '\033[32m') exact=$(printf '\033[1m') plain=$(printf '\033[0m') unmarked=''
fi
heading() {
  bar='────────────────────────────────────────────────────────────────────────'
  printf '\n%s%s\n  %s\n%s%s\n' "${strong}" "${bar}" "$1" "${bar}" "${plain}"
}
number=0
step() { # $1 where it is done, $2 what is done there
  number=$((number + 1))
  printf '\n%s%s. %s: %s%s\n\n' "${strong}" "${number}" "$1" "$2" "${plain}"
}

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
helper=/usr/local/sbin/rootwell-deliver
taking=dev.denyfirst.rootwell=install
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
# does the way to Docker itself. Then the image it starts, or that it builds one.
mounted() {
  printf '%s\n' "$1" | awk '
    { sub(/^ */, ""); sub(/,$/, "") }
    /^\]$/ { other = "" }
    other != "" { print other " " $0 }
    /^"(tmpfs|volumes_from)": \[$/ { other = substr($0, 2, index($0, ":") - 3) }
    /^"use_api_socket": true$/ { print "use_api_socket" }
    /^"build": / { print "build" }
    /^"image": ".*"$/ { print "image " substr($0, 11, length($0) - 11) }
    /^"target": ".*"$/ { print substr($0, 12, length($0) - 12) " " source; source = "" }
    source != "" { print "somewhere " source }
    { source = "" }
    /^"source": ".*"$/ { source = substr($0, 12, length($0) - 12) }' | LC_ALL=C sort
}

# The images a compose file starts.
images_of() { sed -n 's/^[[:space:]]*image:[[:space:]]*//p' "$1" 2>/dev/null | sort -u; }
# True when what this server starts is release $1, by the compose file an
# upgrade kept of it.
starts_kept() {
  starts=$(images_of "${etc}/docker-compose.yml")
  [ -n "${starts}" ] && [ "${starts}" = "$(images_of "${etc}/docker-compose-$1.yml")" ]
}

# What was last begun here is written down, not worked out from the names of
# files (ADR 0115). An upgrade and a way back change several files, one rename
# each, and a run can end between any two. So before the first of them they
# put a file of one line in place, last-step:
#   upgrade OLD NEW          an upgrade; NEW has not started here yet
#   upgraded OLD NEW         the same, done: --back leads to OLD
#   back NEW OLD DIR LEFT    going back: the vault restored into DIR, and the
#                            one of NEW left in LEFT
# with what the file said before under it. That still holds while the first
# file that matters is the old one: the compose file of an upgrade, and the
# data directory in .env of a way back.
#
# what_runs reads it into way, one of upgrading (NEW is in place), upgraded,
# half-back (NEW would open the restored vault) and went-back, or nothing;
# step, the line that says so; lower and upper, the two releases; and current,
# the one that runs.
read_step() {
  way='' lower='' upper='' fresh='' behind=''
  case "$1" in *[!A-Za-z0-9._/\ -]*) return 1 ;; esac
  # shellcheck disable=SC2086 # its words
  set -- $1
  case "${1:-}:$#" in
    upgrade:3) way=upgrading lower=$2 upper=$3 ;;
    upgraded:3) way=upgraded lower=$2 upper=$3 ;;
    back:5) way=half-back upper=$2 lower=$3 fresh=$4 behind=$5 ;;
    *) return 1 ;;
  esac
  is_release "${lower}" && is_release "${upper}"
}
what_runs() {
  current=$(cat "${etc}/release" 2>/dev/null) || current=''
  step=$(sed -n 1p "${etc}/last-step" 2>/dev/null) || step=''
  under=$(sed -n 2p "${etc}/last-step" 2>/dev/null) || under=''
  while [ -n "${step}" ]; do
    read_step "${step}" || refuse "${etc}/last-step does not hold what this script writes there. It says what the last upgrade or way back did: put it back as it was"
    case "${way}" in
      upgrading) if ! starts_kept "${lower}"; then current=${upper}; return; fi ;;
      upgraded) if [ "${current}" = "${upper}" ]; then return; fi ;;
      half-back)
        if starts_kept "${lower}"; then current=${lower} way=went-back; return; fi
        if [ "$(setting ROOTWELL_DATA_DIR 2>/dev/null)" = "${fresh}" ]; then current=${upper}; return; fi ;;
    esac
    # It changed nothing yet, or somebody wrote another release down since.
    step=${under} under=''
  done
  way='' lower='' upper='' fresh='' behind=''
}

# The installation's files change together. Each new one is written beside the
# one it replaces first, which is what needs room; then swap puts them in
# place, one rename each. So a full disk stops this before anything changed.
# Each rename is on the disk before the next, and all are before a release
# opens the vault: a power cut must not bring an old file back beside a vault
# a newer release has opened.
beside() { cat >"${etc}/$1.new" && sync "${etc}/$1.new"; }
swap() {
  for name in "$@"; do
    { mv -- "${etc}/${name}.new" "${etc}/${name}" && settle "${etc}"; } \
      || stopped "${etc}/${name} could not be put in place. Run the same line again"
  done
}
# The names in directory $1, on the disk. Some file systems do not take that
# for a directory, such as a share a backup may lie on: then everything is.
settle() { sync "$1" 2>/dev/null || sync; }
# The new files a stopped run left beside those they were to replace.
drop_new() {
  rm -f -- "${etc}/.env.new" "${etc}/release.new" "${etc}/last-step.new" "${etc}/rootwell-ca.pem.new" \
    "${etc}/docker-compose.yml.new" "${etc}"/docker-compose-v*.yml.new "${helper}.new"
}
# The program that puts certificates in their place on this server (ADR 0136). It
# comes out of the image, whose digest the signature covers, so it is always of
# the release that runs. A release from before it mounts no /delivery, and has
# none: one that is there already stays, and nothing asks it for anything. The
# container it is taken out of never starts.
hands_over() { grep -Eq '^[[:space:]]*target: /delivery$' "$1"; }
no_taking() { # one that a stopped run left
  for left in $(docker ps -a -q --filter "label=${taking}" 2>/dev/null); do docker rm -f "${left}" >/dev/null 2>&1 || true; done
}
take_helper() {
  hands_over "${release_compose}" || return 0
  taken=no
  if from_image=$(docker create --label "${taking}" --network none "${ref}") &&
    docker cp "${from_image}:/rootwell-deliver" "${work}/rootwell-deliver" >/dev/null &&
    test -f "${work}/rootwell-deliver" && ! test -L "${work}/rootwell-deliver"; then taken=yes; fi
  no_taking
  [ "${taken}" = yes ] || stopped "${helper##*/} could not be taken out of the image; nothing of Rootwell's was changed"
}
# It is written beside the one before, as the installation's files are.
helper_beside() {
  rm -f -- "${helper}.new"
  hands_over "${release_compose}" || return 0
  { { test -d "${helper%/*}" || install -d -m 0755 "${helper%/*}"; } &&
    install -m 0755 "${work}/rootwell-deliver" "${helper}.new" && sync "${helper}.new"; } && return
  rm -f -- "${helper}.new"
  stopped "${helper} could not be written, so nothing of Rootwell's was changed: make room there, then run this again"
}
# Its folder is there before Rootwell starts, for Docker would make one that is open
# to everybody on this server: it is root's, and Rootwell's group may enter it.
helper_swap() {
  test -f "${helper}.new" || return 0
  its=$(setting ROOTWELL_GID)
  case "${its}" in '' | *[!0-9]*) its=${uid} ;; esac
  { install -d -o root -g "${its}" -m 0750 "${srv}/delivery" &&
    mv -- "${helper}.new" "${helper}" && settle "${helper%/*}"; } \
    || stopped "${helper} and ${srv}/delivery could not be put in place. See why above, then run the same line again"
}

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
for tool in sed awk grep tar cp mv sync install mktemp systemctl date realpath flock find; do
  command -v "${tool}" >/dev/null 2>&1 || refuse "missing ${tool}"
done
realpath -m -- / >/dev/null 2>&1 || refuse 'realpath does not take -m: install GNU coreutils'
# One run at a time: a second one would change the files this one has read,
# while it waits for an image, and copy a vault as another release left it.
# What a run killed meanwhile left working holds the lock until it is done. A
# run in a terminal whose connection was lost can wait there for hours, so it
# leaves its process group in the file, for the line that ends it.
# Whoever can open the file can hold it, so only root can.
lock=/run/rootwell-install.lock
(umask 077 && : >>"${lock}")
chmod 600 "${lock}"
exec 9<>"${lock}"
if ! flock -w 10 9; then
  holder=$(cat "${lock}")
  case "${holder}" in '' | *[!0-9]*) refuse 'this script is running on this server already: wait until that run ends, then run this again' ;; esac
  refuse "this script is running on this server already, perhaps in a terminal whose connection was lost. Wait until that run ends, or end it: sudo kill -TERM -- -${holder}
Then run this again: it goes on from where that run stopped"
fi
# The third word after the name, which may hold anything but is in brackets.
stat=$(cat "/proc/$$/stat")
# shellcheck disable=SC2086 # its words
set -- ${stat##*) }
printf '%s\n' "$3" >"${lock}"
# What a run killed before it could tidy up left here. The lock says that no
# other run uses it.
find /var/tmp -maxdepth 1 -type d -user root -name 'rootwell-install.??????????' -exec rm -rf -- {} +

# The release's files, copied where only root reaches before any of them is
# looked at. The folder they came in is the person's, and open to every
# program that runs as them; Docker and the image can take minutes to arrive.
# What is checked here is what is used then (ADR 0109). Going back takes the
# compose file the upgrade kept in the installation instead.
from=docker-compose.yml
what_runs
if [ "${back}" = yes ]; then
  if [ "${way}" = went-back ]; then
    # Going back reaches one release. This server is there already, so only
    # the start may be left to do.
    version=${current} from="${etc}/docker-compose.yml" back=went
  else
    is_release "${current}" || refuse "${etc}/release does not say which release this server runs, so there is nothing to go back from"
    [ -n "${way}" ] || refuse "this server runs ${current}, and no upgrade left an earlier release here to go back to"
    version=${lower} from="${etc}/docker-compose-${lower}.yml"
    test -f "${from}" || refuse "${from}, which the upgrade from ${lower} kept to go back with, is not there any more"
  fi
fi
test -f "${from}" || refuse 'run it in the folder that holds the checked docker-compose.yml'
[ -z "${image}" ] || test -f "${image}" || refuse "${image} is not a file"
work=$(mktemp -d /var/tmp/rootwell-install.XXXXXXXXXX) || refuse 'no private folder could be made in /var/tmp'
# A change to SSH that is not done yet: file, once its file is being written, and
# reload, once SSH may have read it. However this run ends, half of it does not
# stay: SSH would read an unchecked file at its next start.
undo=''
undo_ssh() {
  [ -n "${undo}" ] || return 0
  rm -f -- "${rule}.new" "${rule}"
  [ "${undo}" = file ] || systemctl reload-or-restart "${service}" >/dev/null 2>&1 || true
  undo=''
}
trap 'undo_ssh; rm -rf -- "${work}"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
release_compose="${work}/docker-compose.yml"
release_image="${work}/image.tar"
cp -- "${from}" "${release_compose}" || refuse "${from} could not be copied into /var/tmp"
[ -z "${image}" ] || cp -- "${image}" "${release_image}" \
  || refuse "${image} could not be copied into /var/tmp: make room there, then run this again"

# The compose file starts one image, by digest, and builds nothing.
images=$(images_of "${release_compose}")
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
elif test -e "${etc}/last-step"; then
  refuse "${etc}/.env, which names the vault's directory, is not there any more, though Rootwell ran here: put it back as it was. To start over without that vault, remove ${etc}/last-step"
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
  if [ -n "${current}" ] && ! is_release "${current}"; then
    refuse "${etc}/release names ${current}, which is not a release this script can place in order: write there the release this server runs, then run this again"
  fi
  if [ "${back}" = no ]; then
    # What was begun comes first. Another release put over an upgrade that did
    # not start would take its place, and the release that worked would be out
    # of reach.
    [ "${way}" != half-back ] || refuse "going back from ${upper} to ${lower} was stopped half way: run sudo sh install.sh --back again first, then this"
    [ "${way}" != upgrading ] || [ "${version}" = "${upper}" ] \
      || refuse "the upgrade from ${lower} to ${upper} is not done: run its lines again, or go back to ${lower} (sudo sh install.sh --back), then run this again"
  fi
  [ "${ref}" != "$(images_of "${etc}/docker-compose.yml")" ] || same=yes
fi
[ "${back}" = no ] || [ "${upgrade}" = yes ] || refuse "${data} holds no vault, so there is nothing to go back from"
if [ "${back}" = yes ]; then
  copy="${backup}/rootwell-before-${upper}.db"
  test -f "${copy}" || refuse "the copy the upgrade to ${upper} made, ${copy}, is not there any more, so ${version} has no vault to go back to. A backup from the Installation page made under ${version} can be restored instead (docs/CONTAINER-RECOVERY.md)"
  # The vault it leaves is the newer release's. A way back that was stopped
  # half way has put another directory in its place, and wrote down which.
  [ "${way}" = half-back ] || behind=${data}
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
# included, against what .env and the release's compose file say: a vault
# mounted from elsewhere is one this script would not copy before an upgrade,
# or would not see at all, and another image is another release than the one it
# writes down. So each service has exactly its directories, nothing beside or
# inside them, and the release's image. Asked again once Docker is installed,
# where it was missing.
for other in compose.yaml compose.yml; do
  ! test -e "${etc}/${other}" || refuse "${etc}/${other} is there, and Docker Compose takes it in place of the release's docker-compose.yml: move what it changes to docker-compose.override.yml, and remove it"
done
labelled() { docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$1" 2>/dev/null; }
check_services() {
  test -f "${etc}/docker-compose.yml" || return 0
  here=$(images_of "${etc}/docker-compose.yml")
  for service in rootwell maintenance; do
    config=$(compose --profile maintenance config --format json "${service}" 2>/dev/null) \
      || refuse "Docker Compose cannot read the files in ${etc}; see: cd ${etc} && sudo docker compose config"
    wanted=$(printf '/key %s\nimage %s' "${keydir}" "${here}")
    if [ "${service}" = maintenance ]; then
      wanted=$(printf '/backup %s\n/data %s\n%s' "${backup}" "${data}" "${wanted}")
    elif hands_over "${etc}/docker-compose.yml"; then
      wanted=$(printf '/data %s\n/delivery %s\n%s' "${data}" "${srv}/delivery" "${wanted}")
    else
      wanted=$(printf '/data %s\n%s' "${data}" "${wanted}")
    fi
    [ "$(mounted "${config}")" = "${wanted}" ] \
      || refuse "Docker Compose gives the service ${service} other directories than ${etc}/.env names, or another image than the release's: name each directory there, and mount nothing more and change no image in an override. See: cd ${etc} && sudo docker compose --profile maintenance config ${service}"
  done
  if [ "${upgrade}" = no ] && [ -n "$(compose ps -a -q rootwell 2>/dev/null)" ]; then
    refuse "Rootwell has run on this server, but ${data}, which ${etc}/.env names, holds no vault. Mount it again, or restore a backup (docs/CONTAINER-RECOVERY.md). To start over without it: cd ${etc} && sudo docker compose down, then run this again"
  fi
  # The image this server starts says which release it is, where it is here. A
  # release file that says another, written by hand say, would place the next
  # one wrongly.
  if [ "${upgrade}" = yes ] && [ "${same}" = no ] && says=$(labelled "${here}") && [ -n "${says}" ] && [ "${says}" != "${current}" ]; then
    refuse "${etc}/release names ${current}, but this server starts ${says}: write that there (echo ${says} | sudo tee ${etc}/release), then run this again"
  fi
}
[ -n "${packages}" ] || check_services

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

# Rootwell's certificate authority, which is public, in a file of root's that
# every account here can read: the line that ends the browser's warning takes it
# from there over SSH (ADR 0131). It comes out of the vault, so Rootwell is
# stopped for it. Where it cannot be had, as from a release that does not know the
# command, no file is left that names another one, and nothing else stops for it.
keep_authority() {
  if authority=$(compose run --rm -T maintenance authority /data /key/instance.key </dev/null 2>/dev/null) &&
    printf '%s\n' "${authority}" | beside rootwell-ca.pem && one_certificate "${etc}/rootwell-ca.pem.new" &&
    mv -- "${etc}/rootwell-ca.pem.new" "${etc}/rootwell-ca.pem"; then
    settle "${etc}"
  else
    rm -f -- "${etc}/rootwell-ca.pem.new" "${etc}/rootwell-ca.pem"
  fi
}
one_certificate() {
  awk 'NR == 1 { good = $0 == "-----BEGIN CERTIFICATE-----"; next }
    ended { good = 0 }
    $0 == "-----END CERTIFICATE-----" { ended = 1; next }
    $0 !~ /^[A-Za-z0-9+\/=]+$/ { good = 0 }
    END { exit !(good && ended && NR > 2) }' "$1"
}
guide="https://github.com/denyfirst/rootwell/blob/${version}/docs/RECOVERY.md#trust-rootwells-certificate-authority"

# What the person needs, in order, with the setup link last, where it is
# easy to find: the lines for SSH, if it lets nothing through yet, the address
# and the port they reach this server at, and the fingerprint of the authority
# Rootwell made on its first start. The link goes to a terminal only; elsewhere
# the line that makes one is printed instead.
finish() {
  fingerprint=$(since_start | grep -A1 'fingerprint is' | tail -n 1 | tr -d ' \r')
  address=$(reached)
  [ -n "${address}" ] || address=$(hostname)
  let_ssh_through
  login=${account:+${account}@}${address}
  connect="ssh $(ssh_port)"
  # The authority and the setup link come out of the vault, which Rootwell holds
  # while it runs.
  compose stop rootwell >/dev/null 2>&1 || true
  keep_authority
  newlink="cd ${etc} && sudo docker compose stop rootwell && sudo docker compose run --rm maintenance setup-code /data /key/instance.key; sudo docker compose up -d rootwell"
  heading "Rootwell ${version} runs. These steps open it:"
  case "${ssh_says}" in *'sudo sshd -t'*)
    step 'ON THIS SERVER' "let SSH through to Rootwell"
    printf '%s\n' "${ssh_says}" | sed 1d
    ssh_says='' ;;
  esac
  step 'ON YOUR OWN COMPUTER' 'connect'
  if passed_on; then
    cat <<END
This server knows itself by ${address}, an address that nobody reaches from
outside. In the lines of this step and the next, put the one you connect to in its
place.

END
  fi
  cat <<END
Open a terminal there and run this line. Keep its window open while you use
Rootwell:

     ${run}${connect}-L 4180:127.0.0.1:4180 ${login}${plain}

Do you connect with a line of your own, such as a name from ~/.ssh/config?
Then add the same to that line instead: ssh -L 4180:127.0.0.1:4180 my-server
END
  [ -z "${ssh_says}" ] || printf '%s\n' "${ssh_says}"
  step 'ON YOUR OWN COMPUTER' "end the browser's warning"
  cat <<END
What you do in Rootwell is encrypted already, with or without this step. The
browser warns only because it does not know yet who made the certificate:
Rootwell did, on this server.
END
  if test -f "${etc}/rootwell-ca.pem"; then
    cat <<END

One line ends the warning, once on each computer. Run it in a second terminal
window.

On Windows, in PowerShell. Windows then asks, in a window that can open behind the
others: answer Yes if it names Rootwell local authority.

     ${run}& { \$f = "\$env:TEMP\\rootwell-ca-\$(Get-Random).pem"; ${connect}${login} cat ${etc}/rootwell-ca.pem | Out-File -Encoding ascii \$f; Import-Certificate \$f -CertStoreLocation Cert:\\CurrentUser\\Root }${plain}

On macOS, in Terminal. It asks for your password:

     ${run}${connect}${login} cat ${etc}/rootwell-ca.pem >"\$TMPDIR/rootwell-ca.pem" && security add-trusted-cert -r trustRoot -p ssl -k ~/Library/Keychains/login.keychain-db "\$TMPDIR/rootwell-ca.pem"${plain}

Then close the browser, all its windows, and open it again. With an SSH line of
your own, put that before the word cat: ssh my-server cat ...

For Linux, and without SSH to this server, this page shows the way. It may ask
for this fingerprint:
END
  else
    cat <<END

This page shows how to end that, once on each computer. It asks for this
fingerprint:
END
  fi
  cat <<END

     ${exact}${fingerprint}${plain}
     ${guide}
END
  step 'IN YOUR BROWSER' 'make your account'
  if test -t 1; then
    # shellcheck disable=SC2086 # nothing, or an option and its value
    compose run --rm ${unmarked} maintenance setup-code /data /key/instance.key \
      || printf '\nThe setup link was not made. This line, on this server, makes one:\n\n     %s\n' "${newlink}"
  else
    printf 'The setup link is shown on a terminal only. This line, on this server, makes one:\n\n     %s\n' "${newlink}"
  fi
  { start >/dev/null 2>&1 && started; } || stopped "Rootwell did not start again; see: cd ${etc} && sudo docker compose logs rootwell"
}
# The SSH connection this script runs in, as client, its port, server, its
# port: sudo drops it, as it does NO_COLOR. Addresses and ports only; nothing
# when there is none.
connection() {
  # shellcheck disable=SC2046,SC2086 # client, its port, server, its port: split on purpose
  set -- ${SSH_CONNECTION:-} $(of_parent SSH_CONNECTION)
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
# An address of a private network, which nobody reaches from outside it.
private() {
  case "$1" in
    10.* | 192.168.* | 172.1[6-9].* | 172.2[0-9].* | 172.3[01].* | 169.254.* | 127.* | ::1) ;;
    100.6[4-9].* | 100.[7-9][0-9].* | 100.1[01][0-9].* | 100.12[0-7].*) ;;
    [Ff][CcDd][0-9A-Fa-f][0-9A-Fa-f]:* | [Ff][Ee][89AaBb][0-9A-Fa-f]:*) ;;
    *) return 1 ;;
  esac
}
# True where the person came from outside to an address like that: something in
# between, as many cloud servers have it, gave this server the connection, and
# the address the person knows is one this server does not.
passed_on() {
  # shellcheck disable=SC2046 # four fields, split on purpose
  set -- $(connection)
  [ $# -ge 4 ] && private "$3" && ! private "$1"
}
# The port their SSH session reached this server at, as an option of ssh, where
# it is not the one ssh takes by itself (ADR 0126).
ssh_port() {
  # shellcheck disable=SC2046 # four fields, split on purpose
  set -- $(connection)
  case "${4:-22}" in 22 | *[!0-9]*) ;; *) printf -- '-p %s ' "$4" ;; esac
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
# What to do where SSH does not say what it lets the person forward: nothing
# is known to be wrong, so nothing is to be changed yet (ADR 0120).
unanswered() {
  cat <<END

This server's SSH did not say whether ${account:-your account} may forward to
Rootwell's port. If the window with the ssh line shows "administratively
prohibited", docs/install.md has the lines that allow it.
END
}
# The name of the SSH service here: ssh on Debian and Ubuntu, sshd elsewhere.
ssh_service() {
  if systemctl cat ssh.service >/dev/null 2>&1; then echo ssh; else echo sshd; fi
}
# Whether SSH takes files from /etc/ssh/sshd_config.d: sshd_config includes
# them above its first Match line. Read from sshd_config for this alone, and
# where it is not plain, the answer is no: the lines work in sshd_config
# itself too. A system without that file keeps its own elsewhere, and one
# made here would replace it.
takes_files() {
  test -f /etc/ssh/sshd_config || return 0
  test -d /etc/ssh/sshd_config.d || return 1
  awk 'tolower($0) ~ /^[ \t]*match[ \t=]/ { exit }
    tolower($1) == "include" { for (i = 2; i <= NF; i++) if ($i ~ /^(\/etc\/ssh\/)?sshd_config\.d\/\*(\.conf)?$/) found = 1 }
    END { exit !found }' /etc/ssh/sshd_config
}
# The Match blocks that SSH reads, as sshd names them: those in other files too.
blocks() {
  sshd -ddd -T "$@" 2>&1 >/dev/null | tr -d '\r' | sed -n "s/^debug3: checking syntax for 'Match //p"
}
# Whether all of them go by nothing but the words of $2, user|group for the
# account alone. What is not plain here counts as no: any other word, one in
# quotes, a line so long that sshd cuts it, and an sshd that names a block in
# another way (ADR 0125). $1 is the connection, as sshd -C takes it.
go_by() {
  [ "$(echo 'Match all' | blocks -C "$1" -f /dev/stdin | cut -c 1-4)" = "all'" ] || return 1
  one="($2)[[:space:]=]+([^[:space:]\"\\\\']+|\"[^\"\\\\]+\")"
  ! blocks -C "$1" | grep -Eqiv "^(all|${one}([[:space:]]+${one})*)([[:space:]]+#.*)?[[:space:]]*'( on line [0-9]+)?\$"
}
# Whether this server's SSH lets the person's account forward to Rootwell's
# port, asked of sshd itself, with its Match blocks applied as for this
# connection. If not, the lines that allow that one account that one address
# (ADR 0105): what it may forward to already stays, and nothing else opens,
# for it or for any other account. The lines hold for the connections that the
# answer holds for: every one of the account, or, where a block may go by where
# a connection comes from, those from this place to this address and port.
# Lines for all of them could open everywhere what only one place may reach, or
# take from another place what it has (ADR 0125).
# $fix says whether install.sh could do the same itself, with $lines in the file
# $rule: SSH takes files of their own, none is there by that name, and its
# service runs, so that it can be told to read it.
forwarding() {
  fix=''
  # shellcheck disable=SC2046 # four fields, split on purpose
  set -- $(connection)
  if ! command -v sshd >/dev/null 2>&1; then
    # Reached over an SSH server of another kind, or not over SSH at all.
    [ $# -lt 4 ] || unanswered
    return 0
  fi
  if [ -z "${account}" ]; then
    config=$(sshd -T 2>/dev/null) || { unanswered; return 0; }
    if printf '%s\n' "${config}" | grep -Eqix 'allowtcpforwarding (no|remote)|disableforwarding yes'; then
      printf '\nThis server'"'"'s SSH refuses forwarding: docs/install.md shows how to allow your account Rootwell'"'"'s port only.\n'
    fi
    return 0
  fi
  spec="user=${account},host=${1:-127.0.0.1},addr=${1:-127.0.0.1}"
  [ $# -lt 4 ] || spec="${spec},laddr=$3,lport=$4"
  config=$(sshd -T -C "${spec}" 2>/dev/null) || config=''
  tcp=$(printf '%s\n' "${config}" | sed -n 's/^allowtcpforwarding //p')
  open=$(printf '%s\n' "${config}" | sed -n 's/^permitopen //p')
  off=$(printf '%s\n' "${config}" | sed -n 's/^disableforwarding //p')
  case "${tcp}:${open}" in
    *:) unanswered; return 0 ;;
    yes:*|all:*|local:*|remote:*|no:*) ;;
    *) unanswered; return 0 ;;
  esac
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
  match="User ${account}" rule="/etc/ssh/sshd_config.d/00-0-rootwell-${account}" here=''
  if ! go_by "${spec}" 'user|group'; then
    # sshd was asked about the addresses and the port of this connection, not
    # about its routing domain, nor about the name that UseDNS finds for it.
    words='user|group|address|localaddress|localport'
    printf '%s\n' "${config}" | grep -qix 'usedns yes' || words="${words}|host"
    if [ $# -lt 4 ] || ! go_by "${spec}" "${words}"; then
      cat <<END

This server's SSH does not let ${account} forward to Rootwell's port. It has
rules that may go by where a connection comes from, and what they say of
yours is not known here, so no lines are given. docs/install.md, "If SSH
refuses to forward", says what to do.
END
      return 0
    fi
    match="${match} Address $1 LocalAddress $3 LocalPort $4" rule="${rule}+$1+$3+$4" here="from $1 to $3, port $4"
  fi
  rule="${rule}.conf"
  lines="Match ${match}\n\tAllowTcpForwarding ${tcp}\n\tPermitOpen ${open:+${open} }127.0.0.1:4180\n"
  if [ "${off}" = yes ]; then
    lines="${lines}\tDisableForwarding no\n\tAllowAgentForwarding no\n\tAllowStreamLocalForwarding no\n\tX11Forwarding no\n"
  fi
  # shellcheck disable=SC2059 # the lines are a format, as the person's printf takes them
  if takes_files && [ "$(printf "${lines}")" = "$(cat "${rule}" 2>/dev/null)" ]; then
    cat <<END

This server's SSH does not let ${account} forward to Rootwell's port, though
${rule}
allows it: a Match block in a file that SSH reads before that one says no.
END
    return 0
  fi
  if [ -n "${here}" ]; then
    cat <<END

This server's SSH does not let ${account} forward to Rootwell's port, and it has
rules that may go by where a connection comes from. These lines allow that
account this one address, and only for connections like this one, from
$1 to $3, port $4. Everything else stays as it is:
END
  else
    cat <<END

This server's SSH does not let ${account} forward to Rootwell's port. These
lines allow that account this one address and nothing more; every other
account stays as it is:
END
  fi
  if takes_files; then
    printf '%s\n' "  printf '${lines}' | sudo tee ${rule}"
    if ! test -e "${rule}" && ! test -L "${rule}" && systemctl is-active -q "$(ssh_service)" 2>/dev/null; then fix=yes; fi
  else
    # shellcheck disable=SC2059 # as above
    printf "${lines}" | sed 's/^/  /'
    cat <<END
SSH here does not take them from a file of their own. Put them into
/etc/ssh/sshd_config, above its first Match line, or at its end if it has
none. Then run this, and stay connected until a new connection works:
END
  fi
  printf '%s\n' "  sudo sshd -t && sudo systemctl reload $(ssh_service)"
}
# Writes the file $rule, as the person said yes to. sshd checks it before SSH
# reads it, open connections stay open, and where anything of it fails, the
# file goes again and SSH is as it was: $why says what failed.
open_ssh() {
  service=$(ssh_service) why='the file could not be written' undo=file
  # shellcheck disable=SC2059 # the lines are a format, as the person's printf takes them
  if { printf "${lines}" >"${rule}.new" && mv -f -- "${rule}.new" "${rule}"; } 2>/dev/null && why=$(sshd -t 2>&1); then
    why="the service ${service} did not take it" undo=reload
    if systemctl reload "${service}" >/dev/null 2>&1 && sleep 1 && systemctl is-active -q "${service}"; then
      undo=''
      return 0
    fi
  fi
  undo_ssh
  return 1
}
# Where SSH does not let the person through to Rootwell's port, and one file
# changes that, asks them on their terminal and does it on a yes (ADR 0126).
# What is left to do or to know about SSH stands in $ssh_says.
let_ssh_through() {
  account=$(person)
  forwarding >/dev/null
  ssh_says=$(forwarding)
  if [ -z "${fix}" ] || ! test -t 0 || ! test -t 1; then return 0; fi
  heading 'One question about SSH'
  cat <<END

You open Rootwell through SSH, and this server's SSH does not let the account
${account} do that yet. install.sh can allow it now, by writing this file:

  ${rule}

END
  # shellcheck disable=SC2059 # as above
  printf "${lines}" | tr '\t' '~' | sed 's/~/    /; s/^/      /'
  cat <<END

It opens Rootwell's port to that account, and nothing else. How people sign in
and what other accounts may do stay as they are. SSH checks the file before it
reads it, and connections that are open stay open. It reads all its settings
then: a change that somebody made to them and never loaded takes effect too.
END
  [ -z "${here}" ] || printf 'It holds only for connections like this one, %s.\n' "${here}"
  printf '\nType yes to allow it, or no to see the lines and run them yourself: '
  while :; do
    read -r answer || { echo; return 0; }
    case "${answer}" in
      [Yy] | [Yy][Ee][Ss]) break ;;
      [Nn] | [Nn][Oo]) return 0 ;;
    esac
    printf 'Type yes or no: '
  done
  if open_ssh; then
    # Asked of sshd again: a file it reads before this one may still say no.
    ssh_says=$(forwarding)
    [ -n "${ssh_says}" ] || say "This server's SSH lets ${account} through to Rootwell now"
    return 0
  fi
  printf '\nThat did not work, and SSH is as it was: %s\n' "${why}"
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
  is=$(labelled "${ref}") || stopped "Docker does not find ${ref}; nothing of Rootwell's was changed"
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
# the line that removes it. Never the one in use, by the file itself: two
# paths can lead to one file through a link or a mount. Only the vault is
# named, never its directory, which may hold more. A name that is not plain
# gets no line: pasted, it would remove something else.
other_vaults() {
  told=''
  live=$(setting ROOTWELL_DATA_DIR)
  for other in "$@" "${live%/*}"/data*; do
    file="${other}/rootwell.db"
    test -f "${file}" && ! test "${file}" -ef "${live}/rootwell.db" || continue
    file=$(realpath -m -- "${file}")
    case "${file}" in
      *[!A-Za-z0-9._/-]*)
        say "Another directory beside ${live} holds a vault too, under a name this script writes no line for. Look at it yourself"
        continue ;;
    esac
    case "${told}" in *" ${file} "*) continue ;; esac
    told="${told} ${file} "
    say "${file} is another vault, with every key in it, that this server does not use now. Once you are sure you do not need it, remove it: sudo rm ${file}"
  done
}
# Puts in order what upgrades leave. One that is done leaves its own copy of
# the vault and the compose file of the release before: going back starts from
# these. An earlier copy holds the vault as it was then, with every key
# deleted since (ADR 0104). Half a copy, and one for a newer release than the
# one that runs, are of an upgrade that changed nothing, unless this server
# went back from that one. Only Rootwell's own files go, never a link, nor
# another file.
tidy() {
  drop_new
  for old in "${backup}"/rootwell-before-v*.db "${backup}"/rootwell-before-v*.db.part "${etc}"/docker-compose-v*.yml; do
    test -f "${old}" && ! test -L "${old}" || continue
    was=${old##*/}
    was=${was#rootwell-before-}
    was=${was#docker-compose-}
    was=${was%.part}
    was=${was%.db}
    was=${was%.yml}
    is_release "${was}" || continue
    case "${old}" in
      *.part) ;;
      "${etc}"/*) [ "${way}" = upgraded ] && [ "${was}" != "${lower}" ] || continue ;;
      *)
        [ "${was}" != "${upper}" ] || continue
        [ "${way}" = upgraded ] || older "${version}" "${was}" || continue ;;
    esac
    rm -f -- "${old}"
    case "${old}" in "${backup}"/*) say "Removed ${old}, the copy an earlier upgrade made" ;; esac
  done
}
# What holds from now on, $1, in last-step alone; nothing, where no upgrade was
# ever done.
write_down() {
  if [ -z "$1" ]; then
    rm -f -- "${etc}/last-step"
    settle "${etc}"
    return
  fi
  { printf '%s\n' "$1" | beside last-step; } \
    || stopped "Rootwell ${version} runs, but ${etc}/last-step could not be written: make room in ${etc}, then run this again"
  swap last-step
}
# An upgrade is done once its release has started: only now does another one,
# or a way back over it, start from there.
upgrade_done() {
  way=upgraded
  remove_unused_images
  tidy
  write_down "upgraded ${lower} ${upper}"
}
# A way back can be stopped with its last words unsaid, and the person at the
# next line may not know which vault that line goes on with. The step before
# this one says it too, while an upgrade that came after is not done.
which_vault() {
  printf '%s\n' "${step}" "${under}" | while read -r word newer before _ left; do
    [ "${word}" = back ] && test -f "${left}/rootwell.db" || continue
    say "This server went back from ${newer} to ${before}, to the vault from before that upgrade. What was saved under ${newer} is only in the vault it left, ${left}/rootwell.db"
  done
}
the_copy() {
  ! test -f "${copy}" || say "The copy from before, ${copy}, holds every key the vault held, also those you delete from now on. Once ${version} runs well, remove it: sudo rm ${copy}"
}
to_go_back() { printf 'To go back to %s, on the copy from before (%s): sudo sh install.sh --back' "${lower}" "${copy}"; }

# --- Changes ----------------------------------------------------------------
if [ -n "${packages}" ]; then
  say "Installing Docker from this system's packages: ${packages}"
  apt-get update -q
  # shellcheck disable=SC2086 # the package names are words
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q ${packages}
  systemctl enable --now docker
  docker compose version >/dev/null 2>&1 || stopped 'Docker was installed, but docker compose does not answer'
  [ -z "${image}" ] || containerd_store || stopped "nothing of Rootwell's was changed. Docker was installed, but ${older_store}"
  check_services
fi

# The image before anything of Rootwell's changes, so that a failed pull or
# load leaves the server as it was. The one of a release that runs may be gone
# too, as after a docker image prune -a.
fetch_image
take_helper

# The release this server runs, started again: with what .env and an
# override say now, and checked by its own lines. An upgrade stopped once its
# compose file was in place is finished here, and so is a first install
# stopped before the setup link.
if [ "${same}" = yes ] && [ "${back}" != yes ]; then
  if [ "$(cat "${etc}/release" 2>/dev/null)" != "${version}" ]; then
    printf '%s\n' "${version}" | beside release || stopped "${etc}/release could not be written, so nothing was changed: make room in ${etc}, then run this again"
    swap release
  fi
  copy="${backup}/rootwell-before-${version}.db"
  hint="see: cd ${etc} && sudo docker compose logs rootwell"
  if [ "${back}" = went ]; then
    say "This server went back to ${version} already; starting it again"
  elif [ "${way}" = upgrading ]; then
    say "The upgrade from ${lower} to ${version} was not done; finishing it"
    hint=$(to_go_back)
  else
    say "This server runs ${version} already; starting it again"
  fi
  which_vault
  helper_beside
  helper_swap
  compose stop rootwell >/dev/null 2>&1 || true
  keep_authority
  { start && started; } || stopped "Rootwell ${version} did not start; ${hint}"
  if [ "${way}" = upgrading ]; then
    upgrade_done
  else
    # A line above the one that holds was of a run that changed nothing. It
    # goes first: that it changed nothing shows only by a file tidy removes.
    [ "$(sed -n 1p "${etc}/last-step" 2>/dev/null)" = "${step}" ] || write_down "${step}"
    tidy
  fi
  other_vaults ${behind:+"${behind}"}
  [ "${way}" != upgraded ] || the_copy
  if no_account; then
    say 'No account was made yet'
    finish
  else
    # Somebody else's account, or another place: SSH may not let that through.
    let_ssh_through
    [ -z "${ssh_says}" ] || printf '%s\n' "${ssh_says}"
  fi
  exit 0
fi

# What was stopped starts again when a step fails before anything changed: $1
# says what failed, $2 what to do before running this again.
again() {
  drop_new
  # A way back stopped half way: the newer release would open the restored vault.
  [ "${way}" != half-back ] || stopped "$1. $2, then run this again: Rootwell stays stopped until then"
  if start && started; then
    stopped "$1, so nothing changed and Rootwell ${current} runs again. $2, then run this again"
  fi
  stopped "$1, so nothing changed, but Rootwell did not start again; see: cd ${etc} && sudo docker compose logs rootwell"
}
stop_it() {
  say "Stopping Rootwell ${current}"
  compose stop rootwell || stopped "Docker could not stop Rootwell ${current}, so nothing was changed"
}

if [ "${back}" = yes ]; then
  helper_beside
  stop_it
  say "Restoring ${copy}, the vault from before the upgrade to ${upper}, into ${fresh}"
  # By the release that made that vault, with its own compose file and the
  # installation's override, the first name Compose itself would take. The
  # key file is there, so it asks for nothing.
  set -- -f "docker-compose-${version}.yml"
  for override in compose.override.yml compose.override.yaml docker-compose.override.yml docker-compose.override.yaml; do
    ! test -f "${etc}/${override}" || { set -- "$@" -f "${override}"; break; }
  done
  if ! { install -d -m 0700 "${fresh}" && chown --reference="${data}/." "${fresh}" &&
    (cd "${etc}" && ROOTWELL_DATA_DIR="${fresh}" docker compose "$@" \
      run --rm -T maintenance restore "/backup/${copy##*/}" /data /key/instance.key) </dev/null &&
    settle "${fresh}" && settle "${fresh%/*}"; }; then
    rm -rf -- "${fresh}"
    again "the copy could not be restored" "If restore gives no other reason above, make room in ${data%/*}"
  fi
  if ! { cp -p "${etc}/.env" "${etc}/.env.new" &&
    sed "s|^ROOTWELL_DATA_DIR=.*|ROOTWELL_DATA_DIR=${fresh}|" "${etc}/.env" | beside .env &&
    beside docker-compose.yml <"${release_compose}" && printf '%s\n' "${version}" | beside release &&
    printf '%s\n' "back ${upper} ${version} ${fresh} ${behind}" "${step}" | beside last-step; }; then
    rm -rf -- "${fresh}"
    again "${etc} could not be written" "Make room there"
  fi
  # The directory before the compose file: stopped in between, the newer
  # release may open the restored vault, and this line restores another one.
  # The older release never opens a vault a newer one has opened.
  swap last-step .env docker-compose.yml release
  helper_swap
  way=went-back
  keep_authority
  say "Starting Rootwell ${version}"
  { start && started; } || stopped "Rootwell ${version} did not start on the restored vault; see: cd ${etc} && sudo docker compose logs rootwell"
  tidy
  say "Rootwell ${version} runs, on the vault as it was before the upgrade to ${upper}. Everyone signs in again: sessions live in memory."
  other_vaults "${behind}"
  exit 0
fi

if [ "${upgrade}" = yes ]; then
  [ "${version}" != "${current}" ] || stopped "${from} here is another build of ${version} than the one this server runs; nothing of Rootwell's was changed. Download the release again"
  copy="${backup}/rootwell-before-${version}.db"
  which_vault
  helper_beside
  stop_it
  say "Copying the vault to ${copy}"
  # Held while it is copied: a maintenance command in another terminal, or a
  # service started under another name, would write to it meanwhile. Half a
  # copy never has the copy's name.
  rm -f -- "${copy}.part"
  copied=0
  flock -n -E 75 "${data}/rootwell.db" cp -a "${data}/rootwell.db" "${copy}.part" || copied=$?
  [ "${copied}" != 75 ] || again "something else on this server holds the vault open, such as a maintenance command in another terminal" "End that"
  if [ "${copied}" != 0 ] || ! sync "${copy}.part"; then
    rm -f -- "${copy}.part"
    again "the vault could not be copied to ${backup}" "Make room there"
  fi
  # The compose file of the release this server leaves is what going back starts again.
  if ! { beside "docker-compose-${current}.yml" <"${etc}/docker-compose.yml" &&
    beside docker-compose.yml <"${release_compose}" && printf '%s\n' "${version}" | beside release &&
    printf '%s\n' "upgrade ${current} ${version}" "${step}" | beside last-step; }; then
    rm -f -- "${copy}.part"
    again "${etc} could not be written" "Make room there"
  fi
  # All that going back needs is in place before the new compose file is.
  { mv -- "${copy}.part" "${copy}" && settle "${backup}"; } || again "${copy} could not be put in place" "See why above"
  swap "docker-compose-${current}.yml" last-step docker-compose.yml release
  helper_swap
  way=upgrading lower=${current} upper=${version}
  keep_authority
  say "Starting Rootwell ${version}"
  { start && started; } || stopped "Rootwell ${version} did not start on the vault. $(to_go_back)"
  upgrade_done
  say "Rootwell ${version} runs. Everyone signs in again: sessions live in memory."
  say "Does a browser still warn about Rootwell? One line ends that, once on each computer: ${guide}"
  other_vaults ${behind:+"${behind}"}
  the_copy
  exit 0
fi

helper_beside
say "Making ${data}, ${keydir} and ${backup}, private to user ${uid}"
install -d -m 0755 "${etc}" "${srv}"
install -d -m 0700 -o "${uid}" -g "${uid}" "${data}" "${keydir}" "${backup}"
# A person's own lines in a .env that is there already stay, and its rights.
own=''
if test -f "${etc}/.env"; then
  own=$(sed -E '/^ROOTWELL_(UID|GID|DATA_DIR|KEY_DIR|BACKUP_DIR)=/d' "${etc}/.env")
  cp -p "${etc}/.env" "${etc}/.env.new" || own=''
fi
if ! { printf '%s\n' "ROOTWELL_UID=${uid}" "ROOTWELL_GID=${uid}" "ROOTWELL_DATA_DIR=${data}" \
  "ROOTWELL_KEY_DIR=${keydir}" "ROOTWELL_BACKUP_DIR=${backup}" ${own:+"${own}"} | beside .env &&
  beside docker-compose.yml <"${release_compose}" && printf '%s\n' "${version}" | beside release; }; then
  drop_new
  stopped "${etc} could not be written, so nothing was installed: make room there, then run this again"
fi
# What upgrades of an earlier vault did here says nothing about this one.
rm -f -- "${etc}/last-step"
# The settings first: without them Docker Compose does not read the compose
# file, and this run again would stop at that.
swap .env docker-compose.yml release
helper_swap

say 'Making the vault. Its recovery code comes now: write it down, then type SAVED.'
line="sudo sh install.sh --version=${version}"
case "${image}" in '') ;; *[!A-Za-z0-9._/-]*) line="${line} --image=FILE" ;; *) line="${line} --image=${image}" ;; esac
# shellcheck disable=SC2086 # nothing, or an option and its value
if ! compose run --rm ${unmarked} maintenance init /data /key/instance.key --no-setup-code; then
  # What fails once both files are there comes after the vault was made: the code
  # is the one of this key, and it is not shown again.
  if test -f "${data}/rootwell.db" && test -f "${keydir}/instance.key"; then
    stopped "the vault and its key are there, but making them did not end as it should. Keep the recovery code shown above: it is the one of this key. To go on, run this line alone, in this folder:

     ${line}
"
  fi
  stopped "the vault was not made, and a recovery code shown above opens nothing: cross it out if you wrote it down. To start over, with a new code, run this line alone, in this folder:

     ${line}
"
fi

say "Starting Rootwell ${version}"
{ start && started; } || stopped "Rootwell did not start; see: cd ${etc} && sudo docker compose logs rootwell"
finish
exit 0
}
