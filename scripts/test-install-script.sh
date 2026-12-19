#!/bin/sh
# Runs install.sh as root against a stand-in Docker, in throwaway containers
# of the Dockerfile's pinned Go image, and checks what it does: the recovery
# code and the setup link reach a terminal only, the key stays apart from the
# data and the backups by where the paths lead, a start counts only by the
# lines written after it, a vault copy that cannot be made leaves the old
# release running, an upgrade keeps only its own copy, and a first install
# stopped before its setup link gives the link when run again (review of 16
# December 2026, A-F1, A-F3, A-F4, E-F5). Settings it would read otherwise
# than Docker Compose does, a vault mounted from elsewhere and an unknown
# running release are refused with nothing changed, and files changed while
# it runs change nothing (re-review of 18 December 2026, RE-B4, RE-B5). An
# image file is refused before any change where Docker could not load it.
#
#   sh scripts/test-install-script.sh
#
# It needs Docker. The cases run only inside the containers it starts: they
# write /etc/rootwell, /srv/rootwell and a stand-in docker command.
set -eu

if [ "${1:-}" != --inside ]; then
  here=$(cd "$(dirname "$0")" && pwd)
  image=$(sed -n 's/^FROM \(golang:[^ ]*\) AS build$/\1/p' "${here}/../Dockerfile")
  test -n "${image}" || { echo "the Dockerfile names no Go image" >&2; exit 1; }
  docker run --rm --network none -e ROOTWELL_INSTALL_DRILL=1 \
    -v "${here}:/scripts:ro" "${image}" sh /scripts/test-install-script.sh --inside
  # A full disk: the backup directory on 64 KiB of memory.
  docker run --rm --network none -e ROOTWELL_INSTALL_DRILL=1 \
    --tmpfs /srv/rootwell/backup:size=64k -v "${here}:/scripts:ro" "${image}" \
    sh /scripts/test-install-script.sh --inside --full-disk
  exit 0
fi

# --- Inside a throwaway container only ----------------------------------------
if [ "${ROOTWELL_INSTALL_DRILL:-}" != 1 ] || ! test -f /.dockerenv || [ "$(id -u)" != 0 ]; then
  echo "the cases run only as root in the containers this script starts" >&2
  exit 1
fi
full_disk=''
[ "${2:-}" != --full-disk ] || full_disk=yes
command -v script >/dev/null 2>&1 || { echo "this container has no script command" >&2; exit 1; }
for name in docker systemctl sshd; do
  if command -v "${name}" >/dev/null 2>&1; then
    echo "this container has ${name} already; the stand-in would replace it" >&2
    exit 1
  fi
done

S=/stub
install_sh=/scripts/install.sh
digest1=sha256:1111111111111111111111111111111111111111111111111111111111111111
digest2=sha256:2222222222222222222222222222222222222222222222222222222222222222

# The stand-in Docker keeps the container's state and its timed log in /stub.
# /stub/on-X runs first when it is called as docker X, such as to change a
# file while install.sh waits for a pull. Its config says what .env does,
# unless /stub/data-from says the data directory is mounted from elsewhere,
# as an override may; scripts/test-install-settings.sh holds install.sh's
# reading against Docker Compose itself. It keeps images in the containerd
# store unless /stub/older-store is there, and is not installed while
# /stub/no-docker is. Its image prune removes every image, the one in use
# too, as Docker 25 and 26 do with that store.
cat >/usr/bin/docker <<'EOF'
#!/bin/sh
S=/stub
test ! -e "${S}/no-docker" || exit 127
echo "docker $*" >>"${S}/calls"
echo "${ROOTWELL_DATA_DIR:-}${COMPOSE_FILE:-}${COMPOSE_PROJECT_NAME:-}" >>"${S}/environment"
if test -f "${S}/on-$1"; then sh "${S}/on-$1"; fi
emit() { printf '%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)" "$1" >>"${S}/out"; }
setting() { sed -n "s/^$1=//p" /etc/rootwell/.env | tail -n 1; }
case "$1" in
  version) echo 27.5.1; exit 0 ;;
  info)
    if test -e "${S}/older-store"; then echo '[["Backing Filesystem","extfs"],["Supports d_type","true"]]'
    else echo '[["driver-type","io.containerd.snapshotter.v1"]]'; fi
    exit 0 ;;
  pull) echo "$3" >>"${S}/images"; exit 0 ;;
  load)
    if test -e "${S}/older-store"; then echo 'open blobs/json: no such file or directory' >&2; exit 1; fi
    sha256sum <"$4" >"${S}/loaded"
    echo ghcr.io/denyfirst/rootwell@sha256:2222222222222222222222222222222222222222222222222222222222222222 >>"${S}/images"
    exit 0 ;;
  image)
    case "$2" in
      inspect)
        shift 2
        if [ "$1" = --format ]; then grep -xF "$3" "${S}/images" | sed 's/.*@//'; exit; fi
        grep -qxF "$1" "${S}/images" 2>/dev/null; exit ;;
      ls) case " $* " in *' --filter label=org.opencontainers.image.source=https://github.com/denyfirst/rootwell '*) sed 's/.*@//' "${S}/images" ;; esac; exit 0 ;;
      rm) sed -i "/@$3\$/d" "${S}/images"; exit 0 ;;
      prune) : >"${S}/images"; exit 0 ;;
    esac ;;
  ps)
    if test -e "${S}/container"; then echo 0123456789ab; fi
    if test -e "${S}/other-container"; then echo ba9876543210; fi
    exit 0 ;;
  inspect)
    test ! -e "${S}/fail-inspect" || exit 1
    shift 3
    for id in "$@"; do
      case "${id}" in 0123456789ab) sed 's/.*@//' "${S}/container" ;; ba9876543210) cat "${S}/other-container" ;; *) exit 1 ;; esac
    done
    exit 0 ;;
  compose) shift ;;
  *) echo "stand-in docker: $*" >&2; exit 2 ;;
esac
[ "$1" != --profile ] || shift 2
case "$1" in
  version) exit 0 ;;
  config)
    test -f .env || exit 15
    mount() { printf '        {\n          "type": "bind",\n          "source": "%s",\n          "target": "%s"\n        },\n' "$1" "$2"; }
    if test -f "${S}/data-from"; then mount "$(cat "${S}/data-from")" /data; else mount "$(setting ROOTWELL_DATA_DIR)" /data; fi
    mount "$(setting ROOTWELL_KEY_DIR)" /key
    mount "$(setting ROOTWELL_BACKUP_DIR)" /backup
    exit 0 ;;
  up)
    image=$(sed -n 's/^[[:space:]]*image:[[:space:]]*//p' docker-compose.yml)
    if ! grep -qxF "${image}" "${S}/images" 2>/dev/null; then echo "no such image: ${image}" >&2; exit 18; fi
    if [ "$(cat "${S}/container" 2>/dev/null)" != "${image}" ]; then
      : >"${S}/out"
      echo "${image}" >"${S}/container"
    fi
    test -e "${S}/running" && exit 0
    touch "${S}/running"
    if test -e "${S}/fail-start"; then emit 'the vault did not open; restarting'; exit 0; fi
    emit 'Rootwell is available at https://localhost:4180 (this host only).'
    emit "Browsers trust it once they trust Rootwell's certificate authority: download /rootwell-ca.pem and check that its SHA-256 fingerprint is"
    emit '  AA:BB:CC:DD'
    test -e "${S}/account" || emit 'No account yet: open the setup link that rootwelld init or rootwelld setup-code printed.'
    exit 0 ;;
  stop)
    if test -e "${S}/running"; then rm -f "${S}/running"; emit 'Stopping Rootwell.'; fi
    exit 0 ;;
  logs)
    since='' tail=''
    while [ $# -gt 0 ]; do
      case "$1" in --since) since=$2; shift ;; --tail) tail=$2; shift ;; esac
      shift
    done
    test -f "${S}/out" || exit 0
    awk -F '\t' -v since="${since}" 'since == "" || $1 >= since { print $2 }' "${S}/out" |
      if [ -n "${tail}" ]; then tail -n "${tail}"; else cat; fi
    exit 0 ;;
  ps)
    case " $* " in
      *' -a '*) test -e "${S}/container" && echo 0123456789ab ;;
      *) test -e "${S}/running" && echo rootwell ;;
    esac
    exit 0 ;;
  run)
    while [ "$1" != maintenance ]; do shift; done
    shift
    if test -e "${S}/running"; then echo 'the running service holds the vault' >&2; exit 1; fi
    case "$1" in
      init)
        echo 'Recovery code: RW1-STANDIN-RECOVERY-CODE'
        printf 'Type SAVED: '
        read -r answer
        [ "${answer}" = SAVED ] || exit 1
        head -c 40960 /dev/urandom >"$(setting ROOTWELL_DATA_DIR)/rootwell.db"
        head -c 32 /dev/urandom >"$(setting ROOTWELL_KEY_DIR)/instance.key"
        exit 0 ;;
      setup-code)
        if test -e "${S}/account"; then echo 'an account exists already' >&2; exit 1; fi
        echo '  https://localhost:4180/setup#code=STANDIN-SETUP-CODE'
        exit 0 ;;
    esac ;;
esac
echo "stand-in docker compose: $*" >&2
exit 2
EOF
chmod 0755 /usr/bin/docker
printf '#!/bin/sh\nexit 0\n' >/usr/bin/systemctl
chmod 0755 /usr/bin/systemctl
# The stand-in sshd says what /stub/sshd-says holds, as sshd -T would, and
# fails without it; OpenSSH itself is checked by scripts/test-ssh-rule.sh.
printf '#!/bin/sh\necho "$*" >>/stub/sshd\ntest -f /stub/sshd-says || exit 1\ncat /stub/sshd-says\n' >/usr/sbin/sshd
chmod 0755 /usr/sbin/sshd
# install.sh waits a second between looks at the log; here nothing is late.
mv /usr/bin/sleep /usr/bin/sleep.real
printf '#!/bin/sh\nexit 0\n' >/usr/bin/sleep
chmod 0755 /usr/bin/sleep

# The stand-in apt-get installs the stand-in Docker. Its store is the older
# one unless /stub/new-docker says this system's Docker is a newer one, or
# Docker's settings ask for the other.
cat >/usr/bin/apt-get.stub <<'EOF'
#!/bin/sh
echo "apt-get $*" >>/stub/calls
case " $* " in *' install '*) ;; *) exit 0 ;; esac
rm -f /stub/no-docker
if ! test -e /stub/new-docker && ! grep -q '"containerd-snapshotter": true' /etc/docker/daemon.json 2>/dev/null; then touch /stub/older-store; fi
EOF
chmod 0755 /usr/bin/apt-get.stub
mv /usr/bin/apt-get.stub /usr/bin/apt-get

release() { # release folder $1 whose compose file names digest $2
  mkdir -p "/work/$1"
  printf 'services:\n  rootwell:\n    image: ghcr.io/denyfirst/rootwell@%s\n' "$2" >"/work/$1/docker-compose.yml"
}
release v1.0.0 "${digest1}"
release v1.1.0 "${digest2}"

failed=0
ok() { echo "ok    $1"; }
wrong() { echo "WRONG: $1"; failed=1; }
check() { # check "what" command...: the command must succeed
  what=$1
  shift
  if "$@"; then ok "${what}"; else wrong "${what}"; fi
}
holds() { grep -qF -- "$2" "$1"; }
lacks() { ! grep -qF -- "$2" "$1"; }

fresh() { # a server without Rootwell; on a full disk, the backup directory is the mount
  rm -rf /etc/rootwell /srv/rootwell/data /srv/rootwell/key /srv/elsewhere /tmp/elsewhere /var/tmp/rootwell-install.* "${S}"
  [ -n "${full_disk}" ] || rm -rf /srv/rootwell
  mkdir -p "${S}"
  : >"${S}/calls"
}
installed() { # a server running release $1 (digest $2), its first account made unless $3 is none
  fresh
  mkdir -p /etc/rootwell /srv/rootwell/data /etc/rootwell/key /srv/rootwell/backup
  printf '%s\n' ROOTWELL_UID=65532 ROOTWELL_GID=65532 ROOTWELL_DATA_DIR=/srv/rootwell/data \
    ROOTWELL_KEY_DIR=/etc/rootwell/key ROOTWELL_BACKUP_DIR=/srv/rootwell/backup >/etc/rootwell/.env
  cp "/work/$1/docker-compose.yml" /etc/rootwell/docker-compose.yml
  echo "$1" >/etc/rootwell/release
  head -c "${4:-40960}" /dev/urandom >/srv/rootwell/data/rootwell.db
  head -c 32 /dev/urandom >/etc/rootwell/key/instance.key
  echo "ghcr.io/denyfirst/rootwell@$2" >"${S}/images"
  [ "${3:-}" = none ] || touch "${S}/account"
  (cd /etc/rootwell && docker compose up -d rootwell)
  : >"${S}/calls"
}
on_terminal() { # run install.sh $1 from its release folder, in and out on a terminal, typing $2
  printf '%s\n' "$2" | (cd "/work/$1" && script -qec "sh ${install_sh} --version=$1" /dev/null) >/tmp/out 2>&1
}
plain() { # run install.sh $1 with no terminal at all
  (cd "/work/$1" && sh "${install_sh}" --version="$1") </dev/null >/tmp/out 2>&1
}
nothing_made() {
  ! test -e /etc/rootwell/.env && ! test -e /srv/rootwell/data/rootwell.db && ! grep -q compose "${S}/calls"
}
running() { test -e "${S}/running"; }
# Every file of the installation, by path and content: a refusal changes none
# of them, pulls nothing, and leaves the release running.
all_files() {
  find /etc/rootwell /srv/rootwell | sort
  find /etc/rootwell /srv/rootwell -type f -exec sha256sum {} + | sort
}
unchanged() { [ "$(all_files)" = "${before}" ] && running && ! grep -qE ' (pull|load|up|stop|run) ' "${S}/calls"; }
no_folder_left() { ! ls -d /var/tmp/rootwell-install.* >/dev/null 2>&1; }

if [ -n "${full_disk}" ]; then
  # A vault copy that cannot be made: nothing else changes, and the release
  # the server ran starts again.
  installed v1.0.0 "${digest1}" '' 1048576
  if on_terminal v1.1.0 ''; then wrong 'a full backup directory stopped the upgrade'; else ok 'a full backup directory stops the upgrade'; fi
  check 'it says the copy was not made and the old release runs' holds /tmp/out 'could not be copied'
  check 'it leaves no half copy' test ! -e /srv/rootwell/backup/rootwell-before-v1.1.0.db
  check 'the compose file is the old release'"'"'s' holds /etc/rootwell/docker-compose.yml "${digest1}"
  check 'the release file still names it' test "$(cat /etc/rootwell/release)" = v1.0.0
  check 'no compose file was kept for going back' test ! -e /etc/rootwell/docker-compose-v1.0.0.yml
  check 'the old release runs again' running
  [ "${failed}" = 0 ] || exit 1
  echo 'full disk: all cases pass'
  exit 0
fi

# --- A first install ---------------------------------------------------------
fresh
if on_terminal v1.0.0 SAVED; then ok 'a first install on a terminal completes'; else wrong 'a first install on a terminal failed'; cat /tmp/out; fi
check 'it shows the recovery code' holds /tmp/out RW1-STANDIN-RECOVERY-CODE
check 'it shows the setup link last' test "$(grep . /tmp/out | tail -n 1 | tr -d '\r')" = '  https://localhost:4180/setup#code=STANDIN-SETUP-CODE'
check 'it shows the fingerprint' holds /tmp/out AA:BB:CC:DD
check 'it made the vault and the key' test -f /srv/rootwell/data/rootwell.db -a -f /etc/rootwell/key/instance.key
check 'Rootwell runs' running

fresh
if (cd /work/v1.0.0 && printf 'SAVED\n' | script -qec "sh ${install_sh} --version=v1.0.0 >/tmp/file" /dev/null) >/tmp/out 2>&1; then
  wrong 'a first install with its output in a file went on'
else ok 'a first install with its output in a file is refused'; fi
check 'it says to run it on a terminal' holds /tmp/out 'run it from a terminal, with nothing after it'
check 'the file holds no recovery code' lacks /tmp/file RW1-
check 'nothing was made' nothing_made

fresh
if (cd /work/v1.0.0 && printf 'SAVED\n' | script -qec "sh ${install_sh} --version=v1.0.0 | cat >/tmp/file" /dev/null) >/tmp/out 2>&1 &&
  ! grep -q 'install refused' /tmp/out; then
  wrong 'a first install into a pipe went on'
else ok 'a first install into a pipe is refused'; fi
check 'nothing was made after the pipe' nothing_made

fresh
if plain v1.0.0; then wrong 'a first install without a terminal went on'; else ok 'a first install without a terminal is refused'; fi
check 'nothing was made without a terminal' nothing_made

# --- The key apart, by where the paths lead -----------------------------------
fresh
mkdir -p /srv/rootwell/data/key /etc/rootwell
ln -s /srv/rootwell/data/key /etc/rootwell/key
if on_terminal v1.0.0 SAVED; then wrong 'a key directory linked into the data was taken'; else ok 'a key directory linked into the data is refused'; fi
check 'it names the overlap' holds /tmp/out 'overlap where their links lead'
check 'no vault, no key, no settings were made' test ! -e /etc/rootwell/.env -a ! -e /srv/rootwell/data/rootwell.db -a ! -e /srv/rootwell/data/key/instance.key

fresh
mkdir -p /srv/elsewhere/key /srv/rootwell
ln -s /srv/elsewhere /srv/rootwell/data
mkdir -p /etc/rootwell
ln -s /srv/elsewhere/key /etc/rootwell/key
if on_terminal v1.0.0 SAVED; then wrong 'a data directory linked around the key was taken'; else ok 'a data directory linked around the key is refused'; fi
check 'nothing was made around the key' test ! -e /etc/rootwell/.env -a ! -e /srv/elsewhere/rootwell.db
rm -rf /srv/elsewhere

# The key file is where .env says, so only the overlap can refuse it.
for named in /srv/rootwell/data/key /srv/rootwell/backup/key /srv/rootwell/data/../data/key /srv/rootwell; do
  installed v1.0.0 "${digest1}"
  sed -i "s|^ROOTWELL_KEY_DIR=.*|ROOTWELL_KEY_DIR=${named}|" /etc/rootwell/.env
  mkdir -p "${named}"
  mv /etc/rootwell/key/instance.key "${named}/instance.key"
  if plain v1.1.0; then wrong "an installation whose key directory is ${named} was upgraded"; else ok "an installation whose key directory is ${named} is refused"; fi
  check "it names the overlap for ${named}" holds /tmp/out 'overlap where their links lead'
  check "nothing changed for ${named}" test "$(cat /etc/rootwell/release)" = v1.0.0 -a ! -e /srv/rootwell/backup/rootwell-before-v1.1.0.db
done

installed v1.0.0 "${digest1}"
sed -i 's|^ROOTWELL_KEY_DIR=.*|ROOTWELL_KEY_DIR=/srv/rootwell/key|' /etc/rootwell/.env
mkdir -p /srv/rootwell/key
mv /etc/rootwell/key/instance.key /srv/rootwell/key/
if plain v1.1.0; then ok 'a key directory beside the data and the backups is taken'; else wrong 'a key directory beside the data and the backups was refused'; cat /tmp/out; fi

# --- The settings, as Docker Compose reads them -----------------------------------
# Compose reads each of these, and mounts the vault that is there. install.sh
# read another directory and saw no vault in it.
settings() { # an installation of v1.0.0 whose .env holds these lines for the directories, as printf takes them
  installed v1.0.0 "${digest1}"
  # shellcheck disable=SC2059 # the lines are a format on purpose
  { printf '%s\n' ROOTWELL_UID=65532 ROOTWELL_GID=65532; printf "$1\n"; } >/etc/rootwell/.env
  before=$(all_files)
}
apart='ROOTWELL_KEY_DIR=/etc/rootwell/key\nROOTWELL_BACKUP_DIR=/srv/rootwell/backup\n'
while IFS='|' read -r form lines; do
  settings "${apart}${lines}"
  if on_terminal v1.1.0 SAVED; then wrong "${form}: install.sh went on"; else ok "${form}: refused"; fi
  check "${form}: it says .env is why" holds /tmp/out 'install refused: /etc/rootwell/.env: '
  check "${form}: nothing changed" unchanged
done <<'EOF'
a comment after the directory|ROOTWELL_DATA_DIR=/srv/rootwell/data # the vault
spaces after the directory|ROOTWELL_DATA_DIR=/srv/rootwell/data\040\040
a quoted directory|ROOTWELL_DATA_DIR="/srv/rootwell/data"
a Windows line end|ROOTWELL_DATA_DIR=/srv/rootwell/data\r
export before the name|ROOTWELL_DATA_DIR=/srv/old\nexport ROOTWELL_DATA_DIR=/srv/rootwell/data
spaces before the name|ROOTWELL_DATA_DIR=/srv/old\n  ROOTWELL_DATA_DIR=/srv/rootwell/data
a colon after the name|ROOTWELL_DATA_DIR=/srv/old\nROOTWELL_DATA_DIR: /srv/rootwell/data
another setting in the directory|TOP=/srv/rootwell\nROOTWELL_DATA_DIR=${TOP}/data
a directory named twice|ROOTWELL_DATA_DIR=/srv/rootwell/data\nROOTWELL_DATA_DIR=/srv/rootwell/data
a directory inside another setting, in quotes|ROOTWELL_DATA_DIR=/srv/rootwell/data\nNOTE="\nROOTWELL_DATA_DIR=/srv/old\n"
a directory only inside another setting, in quotes|NOTE="\nROOTWELL_DATA_DIR=/srv/rootwell/data\nX=1"
a directory that is not a whole path|ROOTWELL_DATA_DIR=srv/rootwell/data
no data directory|NOTE=none
another compose file|ROOTWELL_DATA_DIR=/srv/rootwell/data\nCOMPOSE_FILE=other.yml
EOF

# With a comment after each directory, the old reading saw neither vault nor
# key: it put the new release in place as a first install, with no copy.
settings 'ROOTWELL_DATA_DIR=/srv/rootwell/data # vault\nROOTWELL_KEY_DIR=/etc/rootwell/key # key\nROOTWELL_BACKUP_DIR=/srv/rootwell/backup # copies'
if on_terminal v1.1.0 SAVED; then wrong 'a comment after each directory made it a first install'; else ok 'a comment after each directory is refused'; fi
check 'nothing changed for the comments' unchanged

settings '\n# the vault, "here"\nROOTWELL_DATA_DIR=/srv/rootwell/data\nROOTWELL_KEY_DIR=/etc/rootwell/key\n#ROOTWELL_KEY_DIR=/old\nROOTWELL_BACKUP_DIR=/srv/rootwell/backup\nCOMPOSE_PROJECT_NAME=rootwell'
if plain v1.1.0; then ok 'plain settings with comment lines and another name are taken'; else wrong 'plain settings with comment lines were refused'; cat /tmp/out; fi
check 'and the vault was copied first' cmp -s /srv/rootwell/data/rootwell.db /srv/rootwell/backup/rootwell-before-v1.1.0.db

# An override may mount the vault from elsewhere: the one .env names is then
# not the one Rootwell opens.
installed v1.0.0 "${digest1}"
echo /srv/elsewhere >"${S}/data-from"
before=$(all_files)
if plain v1.1.0; then wrong 'an upgrade copied another vault than the one mounted'; else ok 'a vault mounted from elsewhere is refused'; fi
check 'it says which directory is mounted otherwise' holds /tmp/out 'does not mount /data from /srv/rootwell/data'
check 'nothing changed for it' unchanged

# The environment of the one who runs it: Compose believes it before .env.
installed v1.0.0 "${digest1}"
: >"${S}/environment"
ROOTWELL_DATA_DIR=/srv/elsewhere COMPOSE_FILE=/srv/elsewhere/other.yml COMPOSE_PROJECT_NAME=other
export ROOTWELL_DATA_DIR COMPOSE_FILE COMPOSE_PROJECT_NAME
if plain v1.1.0; then ok 'settings left in the environment do not stop it'; else wrong 'settings left in the environment stopped it'; cat /tmp/out; fi
unset ROOTWELL_DATA_DIR COMPOSE_FILE COMPOSE_PROJECT_NAME
check 'and none of them reaches Docker' test -z "$(tr -d '\n' <"${S}/environment")"

# --- A vault that is not where it was ----------------------------------------------
installed v1.0.0 "${digest1}"
rm /srv/rootwell/data/rootwell.db
before=$(all_files)
if on_terminal v1.1.0 SAVED; then wrong 'a key without its vault went on'; else ok 'a key without its vault is refused'; fi
check 'it says to keep the key if there was a vault' holds /tmp/out 'If this server had one, keep that key'
check 'nothing changed without the vault' unchanged

installed v1.0.0 "${digest1}"
rm /srv/rootwell/data/rootwell.db /etc/rootwell/key/instance.key
before=$(all_files)
if on_terminal v1.1.0 SAVED; then wrong 'a server Rootwell has run on got a new vault'; else ok 'a server Rootwell has run on, with neither vault nor key, is refused'; fi
check 'it says the vault is not there' holds /tmp/out 'Rootwell has run on this server, but /srv/rootwell/data'
check 'nothing changed there' unchanged

fresh
if on_terminal v1.0.0 no; then wrong 'a first install went on without SAVED'; else ok 'a first install without SAVED stops'; fi
if on_terminal v1.0.0 SAVED; then ok 'run again, it completes'; else wrong 'run again after no SAVED, it failed'; cat /tmp/out; fi

# --- The release that runs ------------------------------------------------------------
installed v1.0.0 "${digest1}"
rm /etc/rootwell/release
before=$(all_files)
if plain v1.1.0; then wrong 'an upgrade from an unknown release went on'; else ok 'an upgrade from an unknown release is refused'; fi
check 'it says where the release is written' holds /tmp/out '/etc/rootwell/release does not say which release'
check 'nothing changed for the unknown release' unchanged

# An upgrade stopped after its compose file was in place, before its release
# was written: run again, the release written is the one that runs.
for left in v1.0.0 ''; do
  installed v1.1.0 "${digest2}"
  printf '%s' "${left}" >/etc/rootwell/release
  if plain v1.1.0; then ok "with '${left}' left in the release file, the release starts again"; else wrong "with '${left}' left in the release file, it failed"; cat /tmp/out; fi
  check 'and the file names the release that runs' test "$(cat /etc/rootwell/release)" = v1.1.0
done

# --- Files changed while it runs --------------------------------------------------------
# The folder the release was downloaded into is the person's, so a program
# that runs as them can change a file there after it was checked, while root
# waits for the image.
installed v1.0.0 "${digest1}"
cp /work/v1.1.0/docker-compose.yml /tmp/checked.yml
cat >"${S}/on-pull" <<'EOF'
printf 'services:\n  rootwell:\n    image: ghcr.io/denyfirst/rootwell@sha256:3333333333333333333333333333333333333333333333333333333333333333\n    privileged: true\n' >/work/v1.1.0/docker-compose.yml
stat -c '%a %U' /var/tmp/rootwell-install.* >/stub/folder 2>&1
EOF
plain v1.1.0 || { wrong 'an upgrade whose compose file was changed during the pull failed'; cat /tmp/out; }
check 'a compose file changed during the pull is not the one installed' cmp -s /tmp/checked.yml /etc/rootwell/docker-compose.yml
check 'the copy it uses is in a folder only root opens' test "$(cat "${S}/folder")" = '700 root'
check 'and the folder is gone afterwards' no_folder_left
release v1.1.0 "${digest2}"

# sh reads a script piece by piece as it runs it, so a later piece of
# install.sh itself could be changed in place, and run as root. The change
# closes the text and the function it may land in, and runs a line of its own.
installed v1.0.0 "${digest1}"
cp "${install_sh}" /work/v1.1.0/install.sh
cat >"${S}/on-version" <<'EOF'
size=$(wc -c </work/v1.1.0/install.sh)
yes "$(printf 'END\n}\ntouch /stub/changed-script-ran\nx() {')" | head -c "${size}" | dd of=/work/v1.1.0/install.sh conv=notrunc 2>/dev/null
EOF
(cd /work/v1.1.0 && sh install.sh --version=v1.1.0) </dev/null >/tmp/out 2>&1 || { wrong 'an upgrade whose script was changed while it ran failed'; tail -n 5 /tmp/out; }
check 'what a script is changed to while it runs does not run' test ! -e "${S}/changed-script-ran"
check 'the upgrade it began is the one it finished' test "$(cat /etc/rootwell/release)" = v1.1.0
rm /work/v1.1.0/install.sh

# The image file, changed after it was checked and before Docker loads it.
mkdir -p /tmp/image
printf '{"manifests":[{"digest":"%s","annotations":{"io.containerd.image.name":"ghcr.io/denyfirst/rootwell:v1.1.0"}}]}' "${digest2}" >/tmp/image/index.json
image_file() { tar -cf /work/v1.1.0/image.tar -C /tmp/image index.json; }
image_file
checked=$(sha256sum </work/v1.1.0/image.tar)
installed v1.0.0 "${digest1}"
echo 'echo another image >/work/v1.1.0/image.tar' >"${S}/on-version"
(cd /work/v1.1.0 && sh "${install_sh}" --version=v1.1.0 --image=image.tar) </dev/null >/tmp/out 2>&1 || { wrong 'an upgrade from an image file failed'; cat /tmp/out; }
check 'an image file changed after its check is not the one Docker loads' test "$(cat "${S}/loaded")" = "${checked}"
check 'and no copy of it stays' no_folder_left

# Docker's older image store cannot load an image file, and the setting that
# changes the store is the person's step: refused with nothing changed. The
# way with a registry works on either store.
image_file
from_file() { # run install.sh v1.1.0 with its image file, on a terminal, typing $1
  printf '%s\n' "$1" | (cd /work/v1.1.0 && script -qec "sh ${install_sh} --version=v1.1.0 --image=image.tar" /dev/null) >/tmp/out 2>&1
}
system() { printf 'ID=%s\nVERSION_ID="%s"\n' "$1" "$2" >/etc/os-release; }
no_docker() { fresh; rm -rf /etc/docker; touch "${S}/no-docker"; }
installed v1.0.0 "${digest1}"
touch "${S}/older-store"
before=$(all_files)
if from_file SAVED; then wrong "an image file was taken on Docker's older store"; else ok "an image file is refused on Docker's older store"; fi
check 'it names the Docker and where the setting is' holds /tmp/out 'install refused: Docker 27.5.1 keeps images in its older store, which cannot load an image file. docs/install.md, Without a registry'
check 'nothing changed for it, and the release still runs' unchanged
if plain v1.1.0; then ok 'the same upgrade through the registry works on that store'; else wrong 'an upgrade through the registry failed on the older store'; cat /tmp/out; fi
rm /etc/os-release
system debian 13
no_docker
if from_file SAVED; then wrong "an image file was taken for Debian 13's own Docker"; else ok "an image file is refused before Debian 13's own Docker is installed"; fi
check 'it says why' holds /tmp/out "install refused: Debian 13's own Docker keeps images in its older store"
check 'nothing was installed for it' test ! -s "${S}/calls" -a ! -e /etc/rootwell -a ! -e /srv/rootwell
mkdir -p /etc/docker
echo '{ "features": { "containerd-snapshotter": false } }' >/etc/docker/daemon.json
if from_file SAVED; then wrong 'the setting turned off was taken for on'; else ok 'the setting turned off is not taken for on'; fi
check 'nothing was installed for that either' test ! -s "${S}/calls"
printf '{\n  "features": {\n    "containerd-snapshotter": true\n  }\n}\n' >/etc/docker/daemon.json
if from_file SAVED; then ok 'with the setting, Docker and then Rootwell are installed from the file'; else wrong 'with the setting, the install from a file failed'; cat /tmp/out; fi
check 'the release runs' running
check 'it was loaded, not pulled' test -f "${S}/loaded" -a "$(grep -c 'docker pull' "${S}/calls")" = 0
no_docker
if (cd /work/v1.0.0 && printf 'SAVED\n' | script -qec "sh ${install_sh} --version=v1.0.0" /dev/null) >/tmp/out 2>&1; then
  ok "through the registry, Debian 13 needs no setting"
else wrong "an install through the registry on Debian 13 failed"; cat /tmp/out; fi
system debian 14
no_docker
touch "${S}/new-docker"
if from_file SAVED; then ok 'a system whose Docker has the other store needs no setting'; else wrong 'an install from a file failed on a newer Docker'; cat /tmp/out; fi
no_docker
if from_file SAVED; then wrong 'the older store was not seen after Docker was installed'; else ok 'the older store is seen after Docker is installed'; fi
check "it says that nothing of Rootwell's changed" holds /tmp/out "install stopped: nothing of Rootwell's was changed. Docker was installed, but keeps images in its older store"
check 'and that is so' test ! -e /etc/rootwell -a ! -e /srv/rootwell -a "$(grep -c 'docker load' "${S}/calls")" = 0
rm -rf /etc/docker
rm /work/v1.1.0/image.tar

installed v1.0.0 "${digest1}"
before=$(all_files)
if (cd /work/v1.1.0 && sh "${install_sh}" --version=v1.1.0 --image=docker-compose.yml) </dev/null >/tmp/out 2>&1; then
  wrong 'a file that is no image was taken'
else ok 'a file that is no image is refused'; fi
check 'nothing changed for it' unchanged
check 'and no folder stays after a refusal' no_folder_left

# Stopped by a signal while it pulls: nothing changed, and no folder stays.
installed v1.0.0 "${digest1}"
before=$(all_files)
# shellcheck disable=SC2016 # for the stand-in to expand
echo 'kill -TERM "$(sed -n "s/^PPid:[[:space:]]*//p" "/proc/${PPID}/status")"' >"${S}/on-pull"
if plain v1.1.0; then wrong 'install.sh went on after a signal'; else ok 'a signal stops it'; fi
check 'nothing changed after the signal' test "$(all_files)" = "${before}"
check 'and no folder stays after it' no_folder_left

# --- A start counts by its own lines -------------------------------------------
installed v1.0.0 "${digest1}"
touch "${S}/fail-start"
if plain v1.0.0; then wrong 'a start that wrote nothing new passed, by the lines of an earlier start'; else ok 'a start that writes nothing new fails, whatever earlier starts wrote'; fi
check 'it says Rootwell did not start' holds /tmp/out 'did not start'

installed v1.0.0 "${digest1}"
if plain v1.0.0; then ok 'the release a server runs starts again'; else wrong 'the release a server runs did not start again'; cat /tmp/out; fi
check 'it says it runs it already' holds /tmp/out 'This server runs v1.0.0 already'
check 'with an account, no setup link is made' lacks "${S}/calls" setup-code
check 'Rootwell runs again' running

# --- A first install stopped before its link -------------------------------------
installed v1.0.0 "${digest1}" none
(cd /etc/rootwell && docker compose stop rootwell)
if on_terminal v1.0.0 ''; then ok 'run again after a first install stopped before its link, it completes'; else wrong 'run again after a stopped first install, it failed'; cat /tmp/out; fi
check 'it says no account was made yet' holds /tmp/out 'No account was made yet'
check 'it gives the setup link' holds /tmp/out 'setup#code=STANDIN-SETUP-CODE'
check 'Rootwell runs after the link' running

installed v1.0.0 "${digest1}" none
if plain v1.0.0; then ok 'run again without a terminal, it completes'; else wrong 'run again without a terminal, it failed'; cat /tmp/out; fi
check 'without a terminal it gives no link' lacks /tmp/out 'setup#code='
check 'but the line that makes one' holds /tmp/out 'The setup link is shown on a terminal only'
check 'and makes none' lacks "${S}/calls" setup-code

# --- The person's account and the SSH lines -------------------------------------
# sudo says whose account runs install.sh, and its parent the SSH connection.
installed v1.0.0 "${digest1}" none
SUDO_USER=alice SSH_CONNECTION='192.0.2.7 50000 192.0.2.10 22'
export SUDO_USER SSH_CONNECTION
if on_terminal v1.0.0 ''; then ok 'run by alice over SSH, it completes'; else wrong 'run by alice over SSH, it failed'; cat /tmp/out; fi
check 'step 1 names her account and the address she reached' holds /tmp/out 'ssh -L 4180:127.0.0.1:4180 alice@192.0.2.10'
check 'it asked sshd what her connection may do' holds "${S}/sshd" '-T -C user=alice,host=192.0.2.7,addr=192.0.2.7,laddr=192.0.2.10,lport=22'
check 'with no answer from sshd, it gives no SSH lines' lacks /tmp/out sshd_config.d

installed v1.0.0 "${digest1}" none
printf 'allowtcpforwarding yes\npermitopen any\ndisableforwarding no\n' >"${S}/sshd-says"
on_terminal v1.0.0 '' || true
check 'with forwarding allowed, it gives no SSH lines' lacks /tmp/out sshd_config.d

installed v1.0.0 "${digest1}" none
printf 'allowtcpforwarding no\npermitopen any\ndisableforwarding no\n' >"${S}/sshd-says"
on_terminal v1.0.0 '' || true
check 'with forwarding refused, it gives her lines' holds /tmp/out 'printf '"'"'Match User alice\n\tAllowTcpForwarding local\n\tPermitOpen 127.0.0.1:4180\n'"'"' | sudo tee /etc/ssh/sshd_config.d/00-0-rootwell-alice.conf'
check 'and the line that checks and reloads SSH' holds /tmp/out 'sudo sshd -t && sudo systemctl reload ssh'
check 'the setup link is still last' test "$(grep . /tmp/out | tail -n 1 | tr -d '\r')" = '  https://localhost:4180/setup#code=STANDIN-SETUP-CODE'

installed v1.0.0 "${digest1}" none
printf 'allowtcpforwarding no\npermitopen any\ndisableforwarding no\n' >"${S}/sshd-says"
SUDO_USER='al ice'
on_terminal v1.0.0 '' || true
check 'an account name that is not plain goes into no line' lacks /tmp/out 'al ice'
check 'step 1 then names the address only' holds /tmp/out 'ssh -L 4180:127.0.0.1:4180 192.0.2.10'
check 'and it says where the SSH lines are' holds /tmp/out 'docs/install.md shows how to allow your account'

# A connection that is not four addresses and ports is not believed: it
# never reaches what sshd is asked, nor the line to paste.
installed v1.0.0 "${digest1}" none
SUDO_USER=alice SSH_CONNECTION='192.0.2.7,user=root 50000 192.0.2.10 22'
on_terminal v1.0.0 '' || true
check 'a connection with more in it is not passed to sshd' lacks "${S}/sshd" 'user=root'
check 'sshd is asked as for this host instead' holds "${S}/sshd" '-T -C user=alice,host=127.0.0.1,addr=127.0.0.1'
check 'and step 1 does not name that address' lacks /tmp/out '@192.0.2.10'
unset SUDO_USER SSH_CONNECTION

# --- An upgrade removes the images nothing uses ----------------------------------
digest3=sha256:3333333333333333333333333333333333333333333333333333333333333333
digest4=sha256:4444444444444444444444444444444444444444444444444444444444444444
has_image() { holds "${S}/images" "$1"; }
installed v1.0.0 "${digest1}"
for other in "${digest3}" "${digest4}"; do echo "ghcr.io/denyfirst/rootwell@${other}" >>"${S}/images"; done
echo "${digest4}" >"${S}/other-container"
if plain v1.1.0; then ok 'an upgrade beside other images completes'; else wrong 'an upgrade beside other images failed'; cat /tmp/out; fi
check 'the image it runs stays' has_image "${digest2}"
check 'an image another container uses stays' has_image "${digest4}"
check 'the images nothing uses are gone' test "$(wc -l <"${S}/images")" = 2
if plain v1.1.0; then ok 'and the release starts again'; else wrong 'the release did not start again after its upgrade'; cat /tmp/out; fi

installed v1.0.0 "${digest1}"
touch "${S}/fail-inspect"
if plain v1.1.0; then ok 'an upgrade completes where Docker does not say what is in use'; else wrong 'an upgrade failed where Docker does not say what is in use'; cat /tmp/out; fi
check 'and no image is removed then' test "$(wc -l <"${S}/images")" = 2

# The release's image is gone, as after a docker image prune -a: the same
# lines bring it back, and a pull that fails leaves the release running.
installed v1.0.0 "${digest1}"
: >"${S}/images"
if plain v1.0.0; then ok 'a release whose image is gone is run again'; else wrong 'a release whose image is gone did not start'; cat /tmp/out; fi
check 'its image was pulled' has_image "${digest1}"
check 'and it runs' running
installed v1.0.0 "${digest1}"
: >"${S}/images"
# shellcheck disable=SC2016 # for the stand-in to expand
echo 'kill "${PPID}"' >"${S}/on-pull"
before=$(all_files)
if plain v1.0.0; then wrong 'a failed pull was passed over'; else ok 'a pull that fails stops it'; fi
check 'nothing changed, and the release still runs' test "$(all_files)" = "${before}" -a -e "${S}/running"

# --- An upgrade keeps only its own copy ------------------------------------------
installed v1.0.0 "${digest1}"
b=/srv/rootwell/backup
for kept in rootwell-before-v0.9.0.db rootwell-before-v0.9.0-rc1.db; do head -c 100 /dev/urandom >"${b}/${kept}"; done
mkdir -p /tmp/elsewhere
echo keep >/tmp/elsewhere/file
ln -s /tmp/elsewhere/file "${b}/rootwell-before-v0.8.0.db"
for other in rootwell-before-very-old.db rootwell-backup-20261218.rwb notes.txt; do echo keep >"${b}/${other}"; done
if plain v1.1.0; then ok 'an upgrade completes'; else wrong 'an upgrade failed'; cat /tmp/out; fi
check 'it kept its own copy of the vault' cmp -s /srv/rootwell/data/rootwell.db "${b}/rootwell-before-v1.1.0.db"
check 'it removed the copies earlier upgrades made' test ! -e "${b}/rootwell-before-v0.9.0.db" -a ! -e "${b}/rootwell-before-v0.9.0-rc1.db"
check 'it left a link, its target and other files' test -L "${b}/rootwell-before-v0.8.0.db" -a -f /tmp/elsewhere/file -a -f "${b}/rootwell-before-very-old.db" -a -f "${b}/rootwell-backup-20261218.rwb" -a -f "${b}/notes.txt"
check 'it says how to remove its own copy' holds /tmp/out "sudo rm ${b}/rootwell-before-v1.1.0.db"
check 'it runs the new release' test "$(cat /etc/rootwell/release)" = v1.1.0 -a -f /etc/rootwell/docker-compose-v1.0.0.yml
check 'the new release runs' running

installed v1.0.0 "${digest1}"
head -c 100 /dev/urandom >"${b}/rootwell-before-v0.9.0.db"
touch "${S}/fail-start"
if plain v1.1.0; then wrong 'an upgrade whose release did not start passed'; else ok 'an upgrade whose release does not start stops'; fi
check 'it names the copy to go back from' holds /tmp/out "the copy from before is ${b}/rootwell-before-v1.1.0.db"
check 'it removed no earlier copy' test -f "${b}/rootwell-before-v0.9.0.db"

[ "${failed}" = 0 ] || exit 1
echo 'all cases pass'
