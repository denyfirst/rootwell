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
# A wrong number is refused by what the image says it is, going back checks
# everything before it stops anything, and an upgrade or a way back killed at
# any step is finished by the same line (re-review of 22 December 2026,
# R2E-1 to R2E-4). So is a first install; one run works at a time, going back
# reaches one release, and no line to paste removes what is in use (F1 to F6
# of the same day; ADR 0115). The program for the server's own certificates is
# always the one of the release that runs, and nobody else on the server gets
# into its folder (ADR 0136).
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
  out=$(mktemp -d)
  trap 'rm -rf -- "${out}"' EXIT
  inside() { # part $1 of the cases, in a container of its own with what else is given
    part=$1
    shift
    if docker run --rm --network none -e ROOTWELL_INSTALL_DRILL=1 "$@" -v "${here}:/scripts:ro" "${image}" \
      sh /scripts/test-install-script.sh --inside "${part}" >"${out}/${part}" 2>&1; then touch "${out}/${part}.passed"; fi
  }
  docker image inspect "${image}" >/dev/null 2>&1 || docker pull -q "${image}" >/dev/null
  # The parts share nothing, so they run at the same time.
  inside cases &
  inside ssh &
  inside helper &
  inside killed-first &
  inside killed-upgrade &
  inside killed-back &
  inside locked &
  # A full disk: the backup directory on 64 KiB of memory.
  inside full-disk --tmpfs /srv/rootwell/backup:size=64k &
  # The same for /etc/rootwell: room for the installation, not for an upgrade.
  # And for /usr/local/sbin, where a small program fits.
  inside full-etc --tmpfs /etc/rootwell:size=16k --tmpfs /usr/local/sbin:size=16k &
  wait
  failed=''
  for part in cases ssh helper killed-first killed-upgrade killed-back locked full-disk full-etc; do
    echo "--- ${part}"
    cat "${out}/${part}"
    test -e "${out}/${part}.passed" || failed="${failed} ${part}"
  done
  [ -z "${failed}" ] || { echo "failed:${failed}" >&2; exit 1; }
  exit 0
fi

# --- Inside a throwaway container only ----------------------------------------
if [ "${ROOTWELL_INSTALL_DRILL:-}" != 1 ] || ! test -f /.dockerenv || [ "$(id -u)" != 0 ]; then
  echo "the cases run only as root in the containers this script starts" >&2
  exit 1
fi
part=${2:-} full_disk=''
case "${part}" in
  cases | ssh | helper | killed-first | killed-upgrade | killed-back | locked) ;;
  full-disk) full_disk=backup ;;
  full-etc) full_disk=etc ;;
  *) echo "no such part: ${part}" >&2; exit 2 ;;
esac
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
digest3=sha256:3333333333333333333333333333333333333333333333333333333333333333
digest4=sha256:4444444444444444444444444444444444444444444444444444444444444444

# The stand-in Docker keeps the container's state and its timed log in /stub.
# /stub/on-X runs first when it is called as docker X, such as to change a
# file while install.sh waits for a pull. Its config says what .env does,
# unless /stub/data-from says the data directory is mounted from elsewhere,
# as an override may; scripts/test-install-settings.sh holds install.sh's
# reading against Docker Compose itself. /stub/mounts adds places to what the
# service mounts, "target source" a line, /stub/no-data takes its vault away,
# and /stub/image-from is an override's image. The images say they are v1.0.0, v1.1.0 and v1.2.0, by the first digit
# of their digest. A start writes that digit beside the vault it opens, so an
# older release on a vault a newer one opened is seen. It keeps images in the
# containerd store unless /stub/older-store is there, and is not installed
# while /stub/no-docker is. Its image prune removes every image, the one in
# use too, as Docker 25 and 26 do with that store. A container made and never
# started is in /stub/taking, and what is copied out of one says its release.
cat >/usr/bin/docker <<'EOF'
#!/bin/sh
# Its own commands, never the wrappers the killed part puts in front of them.
PATH=/usr/bin:/bin
export PATH
S=/stub
test ! -e "${S}/no-docker" || exit 127
echo "docker $*" >>"${S}/calls"
echo "${ROOTWELL_DATA_DIR:-}${COMPOSE_FILE:-}${COMPOSE_PROJECT_NAME:-}" >>"${S}/environment"
if test -f "${S}/on-$1"; then sh "${S}/on-$1"; fi
emit() { printf '%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)" "$1" >>"${S}/out"; }
setting() {
  if [ "$1" = ROOTWELL_DATA_DIR ] && [ -n "${ROOTWELL_DATA_DIR:-}" ]; then echo "${ROOTWELL_DATA_DIR}"; return; fi
  sed -n "s/^$1=//p" /etc/rootwell/.env | tail -n 1
}
case "$1" in
  version) if test -f "${S}/engine"; then cat "${S}/engine"; else echo 27.5.1; fi; exit 0 ;;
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
        if [ "$1" = --format ]; then
          found=$(grep -xF "$3" "${S}/images" 2>/dev/null | head -n 1)
          [ -n "${found}" ] || exit 1
          case "$2" in
            *image.version*) case "${found}" in *@sha256:1*) echo v1.0.0 ;; *@sha256:2*) echo v1.1.0 ;; *@sha256:3*) echo v1.2.0 ;; *) echo ;; esac ;;
            *) echo "${found##*@}" ;;
          esac
          exit 0
        fi
        grep -qxF "$1" "${S}/images" 2>/dev/null; exit ;;
      ls) case " $* " in *' --filter label=org.opencontainers.image.source=https://github.com/denyfirst/rootwell '*) sed 's/.*@//' "${S}/images" ;; esac; exit 0 ;;
      rm) sed -i "/@$3\$/d" "${S}/images"; exit 0 ;;
      prune) : >"${S}/images"; exit 0 ;;
    esac ;;
  create)
    [ "$2 $3 $4 $5" = '--label dev.denyfirst.rootwell=install --network none' ] || exit 2
    grep -qxF "$6" "${S}/images" 2>/dev/null || exit 1
    echo "$6" >"${S}/taking"
    echo aaaaaaaaaaaa
    exit 0 ;;
  cp)
    test ! -e "${S}/fail-cp" || exit 1
    [ "$2" = aaaaaaaaaaaa:/rootwell-deliver ] && test -f "${S}/taking" || exit 1
    # As a Docker that copied a link, or nothing, would.
    if test -e "${S}/link-cp"; then ln -s /etc/passwd "$3"; exit 0; fi
    test ! -e "${S}/no-cp" || exit 0
    { echo "rootwell-deliver of $(sed 's/.*@sha256:\(.\).*/\1/' "${S}/taking")"; test ! -e "${S}/big-helper" || head -c 32768 /dev/zero; } >"$3"
    chmod 0555 "$3"
    exit 0 ;;
  rm)
    if [ "$2 $3" = '-f aaaaaaaaaaaa' ]; then rm -f "${S}/taking"; else echo "$*" >>"${S}/removed"; fi
    exit 0 ;;
  ps)
    if [ "$4" = --filter ]; then
      [ "$5" = label=dev.denyfirst.rootwell=install ] || exit 2
      if test -e "${S}/taking"; then echo aaaaaaaaaaaa; fi
      exit 0
    fi
    if test -e "${S}/taking"; then echo aaaaaaaaaaaa; fi
    if test -e "${S}/container"; then echo 0123456789ab; fi
    if test -e "${S}/other-container"; then echo ba9876543210; fi
    exit 0 ;;
  inspect)
    test ! -e "${S}/fail-inspect" || exit 1
    shift 3
    for id in "$@"; do
      case "${id}" in aaaaaaaaaaaa) sed 's/.*@//' "${S}/taking" ;; 0123456789ab) sed 's/.*@//' "${S}/container" ;; ba9876543210) cat "${S}/other-container" ;; *) exit 1 ;; esac
    done
    exit 0 ;;
  compose) shift ;;
  *) echo "stand-in docker: $*" >&2; exit 2 ;;
esac
authority() { printf '%s\n' '-----BEGIN CERTIFICATE-----' QVVUSE9SSVRZ '-----END CERTIFICATE-----'; }
file=docker-compose.yml
while :; do
  case "$1" in
    --profile) shift 2 ;;
    -f)
      test -f "$2" || exit 14
      [ "$2" = docker-compose.override.yml ] || file=$2
      shift 2 ;;
    *) break ;;
  esac
done
case "$1" in
  version) exit 0 ;;
  config)
    test -f .env || exit 15
    mount() { printf '        {\n          "type": "bind",\n          "source": "%s",\n          "target": "%s"\n        },\n' "$1" "$2"; }
    for service in "$@"; do :; done
    if test -f "${S}/data-from"; then mount "$(cat "${S}/data-from")" /data
    elif [ "${service}" = maintenance ] || ! test -e "${S}/no-data"; then mount "$(setting ROOTWELL_DATA_DIR)" /data; fi
    mount "$(setting ROOTWELL_KEY_DIR)" /key
    if [ "${service}" = maintenance ]; then mount "$(setting ROOTWELL_BACKUP_DIR)" /backup
    elif grep -q 'target: /delivery$' "${file}"; then mount /srv/rootwell/delivery /delivery; fi
    if [ "${service}" != maintenance ] && test -f "${S}/mounts"; then while read -r target source; do mount "${source}" "${target}"; done <"${S}/mounts"; fi
    starts=$(sed -n 's/^[[:space:]]*image:[[:space:]]*//p' "${file}")
    if test -f "${S}/image-from"; then starts=$(cat "${S}/image-from"); fi
    printf '      "image": "%s",\n' "${starts}"
    exit 0 ;;
  up)
    if test -e "${S}/fail-up"; then echo 'the container could not be made' >&2; exit 1; fi
    image=$(sed -n 's/^[[:space:]]*image:[[:space:]]*//p' docker-compose.yml)
    # Docker makes a folder that is not there, and everybody can enter it.
    if grep -q 'target: /delivery$' docker-compose.yml && ! test -d /srv/rootwell/delivery; then
      mkdir -m 0755 /srv/rootwell/delivery
      touch "${S}/docker-made-it"
    fi
    if ! grep -qxF "${image}" "${S}/images" 2>/dev/null; then echo "no such image: ${image}" >&2; exit 18; fi
    if [ "$(cat "${S}/container" 2>/dev/null)" != "${image}" ]; then
      : >"${S}/out"
      echo "${image}" >"${S}/container"
    fi
    test -e "${S}/running" && exit 0
    touch "${S}/running"
    if test -e "${S}/fail-start"; then emit 'the vault did not open; restarting'; exit 0; fi
    release=$(printf '%s' "${image##*sha256:}" | cut -c1)
    opened="$(setting ROOTWELL_DATA_DIR)/opened-by"
    if [ "$(cat "${opened}" 2>/dev/null || echo 0)" -gt "${release}" ]; then touch "${S}/older-opened-newer"; fi
    echo "${release}" >"${opened}"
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
        head -c 32 /dev/urandom >"$(setting ROOTWELL_KEY_DIR)/instance.key"
        test ! -e "${S}/fail-vault" || exit 1
        head -c 40960 /dev/urandom >"$(setting ROOTWELL_DATA_DIR)/rootwell.db"
        test ! -e "${S}/fail-after-vault" || exit 1
        exit 0 ;;
      restore)
        if test -e "${S}/fail-restore"; then echo 'that backup is damaged' >&2; exit 1; fi
        d=$(setting ROOTWELL_DATA_DIR)
        [ -z "$(ls -A "${d}")" ] || { echo 'restore writes only into an empty data directory' >&2; exit 1; }
        cp "$(setting ROOTWELL_BACKUP_DIR)/${2#/backup/}" "${d}/rootwell.db" || exit 1
        sed -n 's/^[[:space:]]*image:.*sha256:\(.\).*/\1/p' "${file}" >"${S}/restored-by"
        echo 'Backup restored.'
        exit 0 ;;
      authority)
        [ "$*" = 'authority /data /key/instance.key' ] || exit 2
        test -f "$(setting ROOTWELL_DATA_DIR)/rootwell.db" || exit 1
        case "$(cat "${S}/authority" 2>/dev/null)" in
          unknown) echo 'usage: rootwelld init ...' >&2; exit 2 ;;
          silent) exit 0 ;;
          words) echo 'Container created' ;;
          cut) printf '%s\n' '-----BEGIN CERTIFICATE-----' QVVUSE9SSVRZ; exit 0 ;;
          empty) printf '%s\n' '-----BEGIN CERTIFICATE-----' '-----END CERTIFICATE-----'; exit 0 ;;
          failed) authority; exit 1 ;;
          two) authority ;;
          more) authority; echo QVVUSE9SSVRZ; exit 0 ;;
        esac
        authority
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
# The stand-in systemctl knows the service ssh, unless /stub/no-ssh-unit says
# this system calls it sshd. It writes down what it was asked to do, says that a
# service runs unless /stub/ssh-stopped is there, and that one does not, a moment
# after it was reloaded with /stub/ssh-dies there. /stub/end-in-reload is a signal
# that install.sh gets meanwhile, and /stub/end-in-check one while sshd checks.
cat >/usr/bin/end-install <<'END'
#!/bin/sh
test -f "/stub/$1" || exit 0
signal=$(cat "/stub/$1")
rm "/stub/$1"
for p in /proc/[0-9]*; do
  if tr '\0' ' ' <"${p}/cmdline" 2>/dev/null | grep -q '^sh /scripts/install.sh '; then kill "-${signal}" "${p#/proc/}" 2>/dev/null; fi
done
END
chmod 0755 /usr/bin/end-install
cat >/usr/bin/systemctl <<'END'
#!/bin/sh
echo "$*" >>/stub/systemctl
case "$*" in
  'cat ssh.service') test ! -e /stub/no-ssh-unit ;;
  'is-active -q ssh') test ! -e /stub/ssh-stopped ;;
  'reload ssh')
    test ! -e /stub/fail-reload || exit 1
    test ! -e /stub/ssh-dies || touch /stub/ssh-dying
    end-install end-in-reload ;;
  'reload-or-restart ssh') rm -f /stub/ssh-stopped ;;
esac
END
chmod 0755 /usr/bin/systemctl
# The stand-in sshd says what /stub/sshd-says holds, as sshd -T would, and
# fails without it; OpenSSH itself is checked by scripts/test-ssh-rule.sh.
cat >/usr/sbin/sshd <<'END'
#!/bin/sh
echo "$*" >>/stub/sshd
if [ "$*" = -t ]; then
  cp /etc/ssh/sshd_config.d/00-0-rootwell-*.conf /stub/checked
  end-install end-in-check
  if test -e /stub/fail-check; then echo '/etc/ssh/sshd_config line 7: Bad configuration option: NoSuch' >&2; exit 255; fi
  exit 0
fi
test -f /stub/sshd-says || exit 1
case "$*" in '-T -C user=alice,'*)
  if test -e /etc/ssh/sshd_config.d/00-0-rootwell-alice.conf && ! test -e /stub/read-before; then
    printf 'allowtcpforwarding local\npermitopen 127.0.0.1:4180\ndisableforwarding no\n'
    exit
  fi ;;
esac
case "$*" in
  -ddd*' -f /dev/stdin') sed "s/^\(.*\)$/debug3: checking syntax for '\1' on line 1/" >&2 ;;
  -ddd*) if test -f /stub/sshd-blocks; then cat /stub/sshd-blocks >&2; fi ;;
esac
cat /stub/sshd-says
END
chmod 0755 /usr/sbin/sshd
# install.sh waits a second between looks at the log; here nothing is late but an
# SSH that ends after its reload.
mv /usr/bin/sleep /usr/bin/sleep.real
printf '#!/bin/sh\ntest ! -e /stub/ssh-dying || mv /stub/ssh-dying /stub/ssh-stopped\n' >/usr/bin/sleep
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

release() { # release folder $1 whose compose file names digest $2, and mounts what takes certificates unless $3 is old
  mkdir -p "/work/$1"
  printf 'services:\n  rootwell:\n    image: ghcr.io/denyfirst/rootwell@%s\n' "$2" >"/work/$1/docker-compose.yml"
  [ "${3:-}" = old ] || printf '    volumes:\n      - type: bind\n        source: /srv/rootwell/delivery\n        target: /delivery\n' >>"/work/$1/docker-compose.yml"
}
# v1.0.0 is from before Rootwell put certificates in their place, as v0.1.0 is.
release v1.0.0 "${digest1}" old
release v1.1.0 "${digest2}"
release v1.2.0 "${digest3}"

helper=/usr/local/sbin/rootwell-deliver
# The program of the release whose digest begins with $1 is there, root's, and so
# is its folder, which nobody but root and Rootwell's group gets into. No container
# is left of taking it out, and no half of it.
helps() {
  test "$(cat "${helper}")" = "rootwell-deliver of $1" && test "$(stat -c '%u:%g %a' "${helper}")" = '0:0 755' &&
    test "$(stat -c '%u:%g %a' /srv/rootwell/delivery)" = '0:65532 750' && no_helper_left && ! test -e "${S}/docker-made-it"
}
no_helper_left() { ! test -e "${helper}.new" && ! test -e "${S}/taking"; }
no_helper() { ! test -e "${helper}" && ! test -e /srv/rootwell/delivery && no_helper_left; }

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
  rm -rf /srv/rootwell/data /srv/rootwell/key /srv/rootwell/delivery "${helper}" "${helper}.new" /srv/elsewhere /tmp/elsewhere /var/tmp/rootwell-install.* "${S}"
  [ "${full_disk}" = etc ] || rm -rf /etc/rootwell
  [ "${full_disk}" = backup ] || rm -rf /srv/rootwell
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
  chown -R 65532:65532 /srv/rootwell/data /etc/rootwell/key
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
# The numbered steps install.sh ends with, each with its place.
steps() { tr -d '\r' </tmp/out | sed -n 's/^\([0-9]\. [A-Z ]*: .*\)$/\1/p'; }
# Every file of the installation, by path and content: a refusal changes none
# of them, pulls nothing, and leaves the release running.
all_files() {
  find /etc/rootwell /srv/rootwell | sort
  find /etc/rootwell /srv/rootwell -type f -exec sha256sum {} + | sort
}
unchanged() { [ "$(all_files)" = "${before}" ] && running && ! grep -qE ' (pull|load|up|stop|run) ' "${S}/calls"; }
no_folder_left() { ! ls -d /var/tmp/rootwell-install.* >/dev/null 2>&1; }

# Going back, from an upgrade of v1.0.0 to v1.1.0 whose vault then changed.
back() { (cd /work/v1.1.0 && sh "${install_sh}" --back "$@") </dev/null >/tmp/out 2>&1; }
d=/srv/rootwell b=/srv/rootwell/backup
named_data() { sed -n 's/^ROOTWELL_DATA_DIR=//p' /etc/rootwell/.env; }
upgraded() {
  installed v1.0.0 "${digest1}"
  chmod 0640 /etc/rootwell/.env
  first=$(sha256sum <"${d}/data/rootwell.db")
  plain v1.1.0 || { wrong 'the upgrade to go back from failed'; cat /tmp/out; }
  head -c 40960 /dev/urandom >"${d}/data/rootwell.db"
  second=$(sha256sum <"${d}/data/rootwell.db")
  : >"${S}/calls"
}
runs_the_first() { # v1.0.0 runs on the vault from before the upgrade, in directory $1
  test "$(cat /etc/rootwell/release)" = v1.0.0 && running && grep -qF "${digest1}" /etc/rootwell/docker-compose.yml &&
    grep -qF "${digest1}" "${S}/container" && test "$(named_data)" = "$1" && test "$(sha256sum <"$1/rootwell.db")" = "${first}" &&
    ! test -e "${S}/older-opened-newer"
}

# What upgrades before this one may have left, by an older install.sh or one
# that was stopped: the compose file of an older release, and an older copy.
older_leftovers() {
  sed "s/sha256:[0-9a-f]*/${digest4}/" /etc/rootwell/docker-compose.yml >/etc/rootwell/docker-compose-v0.9.0.yml
  head -c 40960 /dev/urandom >"${b}/rootwell-before-v1.0.0.db"
}

if [ "${part}" = locked ]; then
  # One run at a time: while an upgrade waits for its image, another one and
  # a way back are refused, and the first one goes on as if alone.
  installed v1.0.0 "${digest1}"
  cat >"${S}/on-pull" <<'EOF'
rm -f /stub/on-pull
(cd /work/v1.2.0 && sh /scripts/install.sh --version=v1.2.0) </dev/null >/stub/second 2>&1; echo "$?" >>/stub/second
(cd /work/v1.1.0 && sh /scripts/install.sh --back) </dev/null >/stub/third 2>&1; echo "$?" >>/stub/third
cat /etc/rootwell/release >/stub/release-then
EOF
  if plain v1.1.0; then ok 'an upgrade completes beside others'; else wrong 'an upgrade beside others failed'; cat /tmp/out; fi
  for other in second third; do
    check "the ${other} run is refused while the first one works" test "$(tail -n 1 "${S}/${other}")" = 1
    check "and says why" holds "${S}/${other}" 'this script is running on this server already'
  done
  check 'they changed nothing' test "$(cat "${S}/release-then")" = v1.0.0 -a "$(cat /etc/rootwell/release)" = v1.1.0 -a "$(ls "${b}")" = rootwell-before-v1.1.0.db
  if back; then ok 'and once it is done, the next one runs'; else wrong 'the lock outlived its run'; cat /tmp/out; fi
  # A first install that waits for SAVED in a terminal nobody sees any more:
  # the refusal has the line that ends it, and then this one goes on.
  fresh
  # Two shells lie between it and its process group, as sudo and others may.
  { sleep.real 60; } | (cd /work/v1.0.0 && script -qec "sh -c 'sh ${install_sh} --version=v1.0.0; exit \$?'; exit \$?" /dev/null) >"${S}/lost" 2>&1 &
  waited=0
  until grep -q 'Type SAVED' "${S}/lost" 2>/dev/null || [ "${waited}" = 100 ]; do sleep.real 0.2; waited=$((waited + 1)); done
  if on_terminal v1.0.0 SAVED; then wrong 'a first install went on beside one that waits'; else ok 'a first install beside one that waits is refused'; fi
  line=$(tr -d '\r' </tmp/out | sed -n 's/.*or end it: sudo \(kill -TERM -- -[0-9]*\)$/\1/p')
  check 'it gives the line that ends the other one' test -n "${line}"
  # As sudo runs it: the command, not the shell's own.
  sh -c "env ${line:-false}" || wrong 'that line failed'
  if on_terminal v1.0.0 SAVED; then ok 'after that line, the first install completes'; else wrong 'after that line, the first install failed'; cat /tmp/out; fi
  check 'with its setup link' holds /tmp/out 'setup#code=STANDIN-SETUP-CODE'
  [ "${failed}" = 0 ] || exit 1
  echo 'locked: all cases pass'
  exit 0
fi

if [ "${part}" = helper ]; then
  # --- The program for this server's own certificates (ADR 0136) --------------------------------
  fresh
  if on_terminal v1.1.0 SAVED; then ok 'a first install brings the program for certificates'; else wrong 'a first install with the program failed'; cat /tmp/out; fi
  check 'it is of that release, and its folder is closed' helps 2
  rm -f "${helper}"
  chmod 0755 /srv/rootwell/delivery
  echo "ghcr.io/denyfirst/rootwell@${digest2}" >"${S}/taking"
  : >"${S}/calls"
  if plain v1.1.0; then ok 'the same line again completes'; else wrong 'the same line again failed'; cat /tmp/out; fi
  check 'it puts back a program that is gone, closes its folder, and removes what a stopped run left' helps 2
  check 'and no other container' test ! -e "${S}/removed"
  if plain v1.2.0; then check 'an upgrade brings its own' helps 3; else wrong 'an upgrade with the program failed'; cat /tmp/out; fi
  if (cd /work/v1.2.0 && sh "${install_sh}" --back) </dev/null >/tmp/out 2>&1; then check 'going back brings the one from before' helps 2; else wrong 'going back with the program failed'; cat /tmp/out; fi
  installed v1.0.0 "${digest1}"
  echo old >"${helper}.new"
  if plain v1.0.0; then check 'a release from before it has none, and takes no half of one' no_helper; else wrong 'a release from before it failed'; cat /tmp/out; fi
  check 'and none was looked for' lacks "${S}/calls" 'docker create'
  rmdir "${helper%/*}" || wrong 'the folder for programs is not empty'
  if plain v1.1.0; then check 'an upgrade from it brings the first one, and a folder for it' helps 2; else wrong 'an upgrade to the program failed'; cat /tmp/out; fi
  if back; then check 'going back to it leaves the program there' helps 2; else wrong 'going back from the program failed'; cat /tmp/out; fi
  # The group Rootwell runs as is the one .env names.
  installed v1.1.0 "${digest2}"
  sed -i 's/^ROOTWELL_GID=.*/ROOTWELL_GID=1234/' /etc/rootwell/.env
  if plain v1.1.0; then check 'another group of Rootwell gets into the folder' test "$(stat -c '%u:%g %a' /srv/rootwell/delivery)" = '0:1234 750'; else wrong 'another group stopped it'; cat /tmp/out; fi
  # Where its own folder cannot be made, that is said, and the same line goes on.
  installed v1.0.0 "${digest1}"
  : >/srv/rootwell/delivery
  if plain v1.1.0; then wrong 'an upgrade went on without the folder'; else ok 'without the folder an upgrade stops'; fi
  check 'it says so' holds /tmp/out "${helper} and /srv/rootwell/delivery could not be put in place."
  rm /srv/rootwell/delivery
  if plain v1.1.0; then check 'the same line then goes on' helps 2; else wrong 'the same line then failed'; cat /tmp/out; fi
  # What cannot be taken out of the image, or is no file, changes nothing.
  for how in fail-cp link-cp no-cp; do
    installed v1.0.0 "${digest1}"
    touch "${S}/${how}"
    before=$(all_files)
    if plain v1.1.0; then wrong "${how}: the upgrade went on without the program"; else ok "${how}: the upgrade stops"; fi
    check "${how}: it says so" holds /tmp/out "rootwell-deliver could not be taken out of the image; nothing of Rootwell's was changed"
    check "${how}: and that is so" test "$(all_files)" = "${before}" -a -e "${S}/running" -a "$(grep -c ' stop ' "${S}/calls")" = 0
    check "${how}: nothing of it is left" no_helper
  done
  # Another folder in its place, by an override say, is refused as any other is.
  installed v1.1.0 "${digest2}"
  echo '/delivery /mnt/other' >"${S}/mounts"
  before=$(all_files)
  if plain v1.1.0; then wrong 'another folder for certificates was taken'; else ok 'another folder for certificates is refused'; fi
  check 'it says which service' holds /tmp/out 'Docker Compose gives the service rootwell other directories'
  check 'and changes nothing' unchanged
  [ "${failed}" = 0 ] || { cat /tmp/out; exit 1; }
  echo 'helper: all cases pass'
  exit 0
fi

if [ "${part}" = ssh ]; then
  # --- The person's account and the SSH lines -------------------------------------
  # sudo says whose account runs install.sh, and its parent the SSH connection.
  installed v1.0.0 "${digest1}" none
  SUDO_USER=alice SSH_CONNECTION='192.0.2.7 50000 192.0.2.10 22'
  export SUDO_USER SSH_CONNECTION
  if on_terminal v1.0.0 ''; then ok 'run by alice over SSH, it completes'; else wrong 'run by alice over SSH, it failed'; cat /tmp/out; fi
  check 'step 1 names her account and the address she reached, and no port, as it is 22' holds /tmp/out '     ssh -L 4180:127.0.0.1:4180 alice@192.0.2.10'
  check 'it asked sshd what her connection may do' holds "${S}/sshd" '-T -C user=alice,host=192.0.2.7,addr=192.0.2.7,laddr=192.0.2.10,lport=22'
  check 'with no answer from sshd, it gives no SSH lines' lacks /tmp/out sshd_config.d
  check 'but says that it has none' holds /tmp/out 'SSH did not say whether alice may forward to'
  check 'under the line it is about, not as a step' test "$(steps | head -n 1)" = '1. ON YOUR OWN COMPUTER: connect'

  # SSH on another port than 22: without it, the line reaches nothing (found on
  # the first real server Rootwell was put on, ADR 0126).
  for port in 28847 2222 '' 2f; do
    installed v1.0.0 "${digest1}" none
    (SSH_CONNECTION="192.0.2.7 50000 192.0.2.10 ${port}" && export SSH_CONNECTION && on_terminal v1.0.0 '') || true
    case "${port}" in
      *[0-9][0-9][0-9]*) check "SSH on port ${port}: the line has it" holds /tmp/out "     ssh -p ${port} -L 4180:127.0.0.1:4180 alice@192.0.2.10" ;;
      *) check "a port that is none, '${port}', goes into no line" lacks /tmp/out 'ssh -p' ;;
    esac
  done

  # A cloud passes connections on to an address of its own network. The person
  # does not reach that one, and only they know the other.
  for way in '198.51.100.7 172.31.5.4' '2001:db8::7 fd12:3456::4' '198.51.100.7 100.100.0.4' \
    '10.0.0.7 172.31.5.4' '192.168.1.7 192.168.1.5' '100.64.0.7 100.64.0.5' '198.51.100.7 192.0.2.10' '198.51.100.7 172.32.0.4' '198.51.100.7 100.128.0.4'; do
    installed v1.0.0 "${digest1}" none
    (SSH_CONNECTION="${way%% *} 50000 ${way#* } 22" && export SSH_CONNECTION && on_terminal v1.0.0 '') || true
    case "${way}" in
      198*' 172.31.5.4' | 2001* | *' 100.100.0.4')
        check "from ${way}: it says that the address is another one" holds /tmp/out "This server knows itself by ${way#* }, an address that nobody reaches from"
        check "from ${way}: before the line that has it" test "$(tr -d '\r' </tmp/out | grep -n 'nobody reaches from' | cut -d: -f1)" -lt "$(tr -d '\r' </tmp/out | grep -n -- "alice@${way#* }" | head -n 1 | cut -d: -f1)" ;;
      *) check "from ${way}: the address is the one she reached" lacks /tmp/out 'This server knows itself by' ;;
    esac
  done

  installed v1.0.0 "${digest1}" none
  printf 'allowtcpforwarding yes\npermitopen any\ndisableforwarding no\n' >"${S}/sshd-says"
  on_terminal v1.0.0 '' || true
  check 'with forwarding allowed, it gives no SSH lines' lacks /tmp/out sshd_config.d
  check 'and says nothing of SSH' lacks /tmp/out "This server's SSH"

  # Reached over an SSH server of another kind, there is no sshd to ask.
  installed v1.0.0 "${digest1}" none
  mv /usr/sbin/sshd /usr/sbin/sshd.away
  on_terminal v1.0.0 '' || true
  check 'with no sshd, it says that SSH did not answer' holds /tmp/out 'SSH did not say whether alice may forward to'
  installed v1.0.0 "${digest1}" none
  (unset SSH_CONNECTION && on_terminal v1.0.0 '') || true
  check 'with no sshd and no SSH connection, it says nothing of SSH' lacks /tmp/out "This server's SSH"
  mv /usr/sbin/sshd.away /usr/sbin/sshd

  installed v1.0.0 "${digest1}" none
  printf 'allowtcpforwarding no\npermitopen any\ndisableforwarding no\n' >"${S}/sshd-says"
  on_terminal v1.0.0 '' || true
  check 'with forwarding refused, it gives her lines' holds /tmp/out 'printf '"'"'Match User alice\n\tAllowTcpForwarding local\n\tPermitOpen 127.0.0.1:4180\n'"'"' | sudo tee /etc/ssh/sshd_config.d/00-0-rootwell-alice.conf'
  check 'and the line that checks and reloads SSH' holds /tmp/out 'sudo sshd -t && sudo systemctl reload ssh'
  check 'they are the first step, on the server, before she connects' test "$(steps)" = "1. ON THIS SERVER: let SSH through to Rootwell
2. ON YOUR OWN COMPUTER: connect
3. ON YOUR OWN COMPUTER: end the browser's warning
4. IN YOUR BROWSER: make your account"
  check 'the setup link is still last' test "$(grep . /tmp/out | tail -n 1 | tr -d '\r')" = '  https://localhost:4180/setup#code=STANDIN-SETUP-CODE'

  # Asked on the terminal, install.sh does it itself after a yes, and after nothing
  # else (ADR 0126).
  d=/etc/ssh/sshd_config.d
  hers="${d}/00-0-rootwell-alice.conf"
  asked='Type yes to allow it, or no to see the lines and run them yourself:'
  printf 'Match User alice\n\tAllowTcpForwarding local\n\tPermitOpen 127.0.0.1:4180\n' >/tmp/hers
  refusing() { # a server without an account yet, whose SSH lets nothing through; $1 is made in /stub
    installed v1.0.0 "${digest1}" none
    rm -rf "${d}"
    mkdir -p "${d}"
    printf 'allowtcpforwarding no\npermitopen any\ndisableforwarding no\n' >"${S}/sshd-says"
    [ -z "${1:-}" ] || touch "${S}/$1"
  }
  told() { sed -n '/^reload/p' "${S}/systemctl"; }
  untouched() { test -z "$(ls -A "${d}")" && test -z "$(told)"; }
  for typed in yes YES y 'maybe
yes' '
sure
Yes'; do
    said=$(printf '%s' "${typed}" | tr '\n' '/')
    refusing
    if on_terminal v1.0.0 "${typed}"; then ok "'${said}': it completes"; else wrong "'${said}': it failed"; cat /tmp/out; fi
    check "'${said}': it asked" holds /tmp/out "${asked}"
    check "'${said}': the file is hers, and holds what it showed" cmp -s /tmp/hers "${hers}"
    check "'${said}': anybody may read it, and root alone change it" test "$(stat -c '%a %u' "${hers}")" = '644 0'
    check "'${said}': nothing else is there" test "$(ls -A "${d}")" = 00-0-rootwell-alice.conf
    check "'${said}': sshd checked that file" cmp -s /tmp/hers "${S}/checked"
    check "'${said}': SSH was reloaded, once" test "$(told)" = 'reload ssh'
    check "'${said}': it says so" holds /tmp/out "This server's SSH lets alice through to Rootwell now"
    check "'${said}': no line to run is left" lacks /tmp/out 'sudo tee'
    check "'${said}': three steps are left" test "$(steps | wc -l)" = 3
    check "'${said}': the setup link is last" test "$(grep . /tmp/out | tail -n 1 | tr -d '\r')" = '  https://localhost:4180/setup#code=STANDIN-SETUP-CODE'
  done
  check 'what is no answer is asked about again, each time' test "$(tr -d '\r' </tmp/out | grep -o 'Type yes or no: ' | wc -l)" = 2
  check 'it shows the file before it asks' holds /tmp/out "  ${hers}"
  check 'and what goes into it' holds /tmp/out '          PermitOpen 127.0.0.1:4180'
  for typed in no N '' 'yes please'; do
    refusing
    if on_terminal v1.0.0 "${typed}"; then ok "'${typed}': it completes"; else wrong "'${typed}': it failed"; cat /tmp/out; fi
    check "'${typed}': it asked" holds /tmp/out "${asked}"
    check "'${typed}': nothing of SSH was changed" untouched
    check "'${typed}': the lines are the first of four steps" test "$(steps | sed -n '1p;$=' | tr '\n' ' ')" = '1. ON THIS SERVER: let SSH through to Rootwell 4 '
  done

  # What fails leaves SSH as it was, says what failed, and leaves her the lines.
  for how in fail-check fail-reload ssh-dies; do
    refusing "${how}"
    if on_terminal v1.0.0 yes; then ok "${how}: it completes"; else wrong "${how}: it failed"; cat /tmp/out; fi
    check "${how}: the file is gone again" test -z "$(ls -A "${d}")"
    check "${how}: it says that SSH is as it was" holds /tmp/out 'That did not work, and SSH is as it was: '
    check "${how}: it gives the lines" holds /tmp/out "sudo tee ${hers}"
    check "${how}: it does not say that SSH lets her through" lacks /tmp/out 'through to Rootwell now'
    case "${how}" in
      fail-check)
        check "${how}: it says what sshd said" holds /tmp/out 'line 7: Bad configuration option: NoSuch'
        check "${how}: SSH was told nothing" test -z "$(told)" ;;
      *)
        check "${how}: SSH read again what it had" test "$(told | tr '\n' ' ')" = 'reload ssh reload-or-restart ssh '
        check "${how}: SSH runs" test ! -e "${S}/ssh-stopped" ;;
    esac
  done
  # Ended half way, by a lost connection say, it leaves nothing of the change, and
  # the line run again asks again.
  for ended in 'end-in-check TERM' 'end-in-check HUP' 'end-in-reload TERM' 'end-in-reload HUP'; do
    refusing
    echo "${ended#* }" >"${S}/${ended%% *}"
    if on_terminal v1.0.0 yes; then wrong "${ended}: it went on"; else ok "${ended}: it ends"; fi
    check "${ended}: the file is gone again" test -z "$(ls -A "${d}")"
    case "${ended}" in
      end-in-check*) check "${ended}: SSH was told nothing" test -z "$(told)" ;;
      *) check "${ended}: SSH read again what it had" test "$(told | tr '\n' ' ')" = 'reload ssh reload-or-restart ssh ' ;;
    esac
    if on_terminal v1.0.0 yes; then ok "${ended}: the line run again completes"; else wrong "${ended}: the line run again failed"; cat /tmp/out; fi
    check "${ended}: it asks and does it then" cmp -s /tmp/hers "${hers}"
  done
  refusing
  rm -rf "${d}"
  on_terminal v1.0.0 yes || true
  check 'where the file cannot be written, it says so' holds /tmp/out 'SSH is as it was: the file could not be written'
  check 'and SSH was told nothing' test -z "$(told)"
  refusing read-before
  on_terminal v1.0.0 yes || true
  check 'where a file read before says no still, it says why' holds /tmp/out 'allows it: a Match block in a file that SSH reads before that one says no.'
  check 'and not that SSH lets her through' lacks /tmp/out 'through to Rootwell now'

  # It does not ask where it could not do it, or would write over somebody's file.
  not_asked() { # $1 what
    check "$1: it does not ask" lacks /tmp/out "${asked}"
    check "$1: SSH was told nothing" test -z "$(told)"
    check "$1: it gives the lines" holds /tmp/out 'Match User alice'
  }
  refusing
  (plain v1.0.0) || wrong 'without a terminal, it failed'
  not_asked 'without a terminal'
  check 'without a terminal: no file was written' untouched
  refusing
  (cd /work/v1.0.0 && script -qec "yes | sh ${install_sh} --version=v1.0.0" /dev/null) </dev/null >/tmp/out 2>&1 || wrong 'with a program that answers, it failed'
  not_asked 'a program would answer'
  check 'a program would answer: no file was written' untouched
  refusing
  echo '# her own' >"${hers}"
  touch "${S}/read-before"
  on_terminal v1.0.0 yes || true
  not_asked 'a file by that name is there'
  check 'a file by that name is there: it stays' test "$(cat "${hers}")" = '# her own'
  refusing ssh-stopped
  on_terminal v1.0.0 yes || true
  not_asked "SSH's service does not run"
  refusing
  printf 'AllowTcpForwarding no\n' >/etc/ssh/sshd_config
  on_terminal v1.0.0 yes || true
  not_asked 'SSH takes no files of their own'
  check 'SSH takes no files of their own: sshd_config stays' test "$(cat /etc/ssh/sshd_config)" = 'AllowTcpForwarding no'
  rm /etc/ssh/sshd_config

  # Once Rootwell has its account, the line run again is for whoever SSH does not
  # let through yet: somebody else's account, or another place.
  refusing
  touch "${S}/account"
  if on_terminal v1.0.0 yes; then ok 'run again after the account was made, it completes'; else wrong 'run again after the account was made, it failed'; cat /tmp/out; fi
  check 'it asks and does it then too' cmp -s /tmp/hers "${hers}"
  check 'and makes no setup link' lacks /tmp/out 'setup#code='
  refusing
  touch "${S}/account"
  on_terminal v1.0.0 no || true
  check 'after a no, it gives the lines' holds /tmp/out "sudo tee ${hers}"
  rm -rf "${d}"

  # And in one go: a first install, SAVED, yes.
  fresh
  mkdir -p "${d}"
  printf 'allowtcpforwarding no\npermitopen any\ndisableforwarding no\n' >"${S}/sshd-says"
  if on_terminal v1.0.0 'SAVED
yes'; then ok 'a first install with SAVED and yes completes'; else wrong 'a first install with SAVED and yes failed'; cat /tmp/out; fi
  check 'her file is there' cmp -s /tmp/hers "${hers}"
  check 'and three steps are left' test "$(steps | wc -l)" = 3
  rm -rf "${d}"

  installed v1.0.0 "${digest1}" none
  printf 'allowtcpforwarding no\npermitopen any\ndisableforwarding no\n' >"${S}/sshd-says"
  printf "debug3: checking syntax for 'Match Address 10.0.0.0/8' on line 3\r\n" >"${S}/sshd-blocks"
  on_terminal v1.0.0 '' || true
  check 'where SSH goes by the address, its lines are for her connection alone' holds /tmp/out 'printf '"'"'Match User alice Address 192.0.2.7 LocalAddress 192.0.2.10 LocalPort 22\n\tAllowTcpForwarding local\n\tPermitOpen 127.0.0.1:4180\n'"'"' | sudo tee /etc/ssh/sshd_config.d/00-0-rootwell-alice+192.0.2.7+192.0.2.10+22.conf'
  check 'and it says which connection' holds /tmp/out '192.0.2.7 to 192.0.2.10, port 22. Everything else stays as it is:'
  refusing
  printf "debug3: checking syntax for 'Match Address 10.0.0.0/8' on line 3\r\n" >"${S}/sshd-blocks"
  on_terminal v1.0.0 yes || true
  check 'there it asks for her connection alone' holds /tmp/out 'It holds only for connections like this one, from 192.0.2.7 to 192.0.2.10, port 22.'
  check 'and a yes writes a file for it' test "$(sed -n 1p "${d}/00-0-rootwell-alice+192.0.2.7+192.0.2.10+22.conf")" = 'Match User alice Address 192.0.2.7 LocalAddress 192.0.2.10 LocalPort 22'
  installed v1.0.0 "${digest1}" none
  printf 'allowtcpforwarding no\npermitopen any\ndisableforwarding no\nusedns yes\n' >"${S}/sshd-says"
  printf "debug3: checking syntax for 'Match Host *.example' on line 3\r\n" >"${S}/sshd-blocks"
  on_terminal v1.0.0 '' || true
  check 'where SSH goes by a name that it looks up, it gives no SSH lines' lacks /tmp/out sshd_config.d
  check 'and says why, and where to read on' holds /tmp/out 'rules that may go by where a connection comes from'
  rm "${S}/sshd-blocks"

  installed v1.0.0 "${digest1}" none
  printf 'allowtcpforwarding no\npermitopen any\ndisableforwarding no\n' >"${S}/sshd-says"
  touch "${S}/no-ssh-unit"
  on_terminal v1.0.0 '' || true
  check 'where the service is called sshd, the line reloads sshd' holds /tmp/out 'sudo sshd -t && sudo systemctl reload sshd'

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
  [ "${failed}" = 0 ] || exit 1
  echo 'ssh: all cases pass'
  exit 0
fi

case "${part}" in killed-*)
  # Killed at any step, then run again. Each outside command that reads or
  # changes the installation is one step. install.sh is killed before it, and
  # the same line is run again: it has to finish what it began. The wrappers
  # lie in the folder install.sh looks in first, and count only while
  # /stub/kill-at is there.
  steps='docker cp mv sync install sed chown rm cat'
  cat >/tmp/wrapper <<'EOF'
#!/bin/sh
me=${0##*/}
if /usr/bin/test -f /stub/kill-at; then
  # A line for each step: the commands of a pipe count at the same moment.
  echo "${me}" >>/stub/step
  if [ "$(/usr/bin/wc -l </stub/step)" -ge "$(/usr/bin/cat /stub/kill-at 2>/dev/null || echo 1000)" ]; then
    echo "${me} $*" >/stub/killed-before
    /usr/bin/rm -f /stub/kill-at
    for p in /proc/[0-9]*; do
      if tr '\0' ' ' <"${p}/cmdline" 2>/dev/null | grep -q '^sh /scripts/install.sh '; then kill -9 "${p#/proc/}" 2>/dev/null; fi
    done
    exit 1
  fi
fi
exec "/usr/bin/${me}" "$@"
EOF
  chmod 0755 /tmp/wrapper
  # shellcheck disable=SC2086 # the names are words
  for step in ${steps}; do /usr/bin/cp /tmp/wrapper "/usr/sbin/${step}"; done
  drill() { # $1 what, $2 how it is set up, $3 the line, $4 how it has to end, $5 the line run then, if another
    at=1 bad=0
    while :; do
      "$2"
      /usr/bin/rm -f "${S}/step"
      echo "${at}" >"${S}/kill-at"
      ended=0
      "$3" 2>/dev/null || ended=$?
      if test -f "${S}/kill-at"; then
        # There is no such step: the line ran to its end, and has to have done
        # its work. One that failed by itself would end the drill unseen. Not
        # the wrapper: this one would be the step that is waited for.
        /usr/bin/rm -f "${S}/kill-at"
        if [ "${ended}" != 0 ] || ! "$4"; then
          wrong "$1, not killed, failed after $(/usr/bin/wc -l <"${S}/step") steps:"
          tail -n 4 /tmp/out
          bad=1
        fi
        break
      fi
      # Whoever starts what is there now, a person say, must not open a vault
      # with an older release than the one that opened it last.
      if test -f /etc/rootwell/.env && test -f /etc/rootwell/docker-compose.yml &&
        [ "$(/usr/bin/cat "$(named_data)/opened-by" 2>/dev/null || echo 0)" -gt "$(/usr/bin/sed -n 's/^[[:space:]]*image:.*sha256:\(.\).*/\1/p' /etc/rootwell/docker-compose.yml)" ]; then
        wrong "$1, killed before step ${at} ($(/usr/bin/cat "${S}/killed-before")): an older release would open a newer one's vault"
        bad=1
      fi
      if ! "${5:-$3}" || ! "$4"; then
        wrong "$1, killed before step ${at} ($(/usr/bin/cat "${S}/killed-before")), then run again:"
        tail -n 4 /tmp/out
        bad=1
      fi
      at=$((at + 1))
    done
    [ "${at}" -gt 15 ] || { wrong "$1: only ${at} steps were tried"; bad=1; }
    [ "${bad}" = 1 ] || ok "$1: killed before each of its $((at - 1)) steps, the line run then finishes it"
  }
  # And the program for this server's certificates is the one of the release that
  # runs; one from before that has none leaves what is there.
  none_new() {
    test -z "$(find /etc/rootwell "${b}" -name '*.new' -o -name '*.part')" && no_helper_left || return 1
    case "$(cat /etc/rootwell/release)" in v1.1.0) helps 2 ;; v1.2.0) helps 3 ;; esac
  }
  first_line() { on_terminal v1.1.0 SAVED; }
  after_first() {
    test "$(cat /etc/rootwell/release)" = v1.1.0 && running && none_new && test -f "${d}/data/rootwell.db" && test -f /etc/rootwell/key/instance.key &&
      test "$(grep . /tmp/out | tail -n 1 | tr -d '\r')" = '  https://localhost:4180/setup#code=STANDIN-SETUP-CODE'
  }
  before_upgrade() {
    installed v1.0.0 "${digest1}"
    older_leftovers
    echo "ghcr.io/denyfirst/rootwell@${digest4}" >>"${S}/images"
    first=$(sha256sum <"${d}/data/rootwell.db")
  }
  upgrade_line() { plain v1.1.0; }
  after_upgrade() {
    test "$(cat /etc/rootwell/release)" = v1.1.0 && running && grep -qF "${digest2}" "${S}/container" && test "$(ls "${b}")" = rootwell-before-v1.1.0.db &&
      test "$(cat /etc/rootwell/last-step)" = 'upgraded v1.0.0 v1.1.0' && none_new &&
      test "$(sha256sum <"${b}/rootwell-before-v1.1.0.db")" = "${first}" && grep -qF "${digest1}" /etc/rootwell/docker-compose-v1.0.0.yml &&
      ! test -e /etc/rootwell/docker-compose-v0.9.0.yml && test "$(cat "${S}/images")" = "ghcr.io/denyfirst/rootwell@${digest2}" &&
      holds /tmp/out "remove it: sudo rm ${b}/rootwell-before-v1.1.0.db" && ! test -e "${S}/older-opened-newer"
  }
  before_back() {
    upgraded
    older_leftovers
  }
  back_line() { back; }
  after_back() { runs_the_first "$(named_data)" && none_new; }
  # Another line than the one that was stopped goes on only where nothing had
  # changed, or where it was done. In between it is refused, and says what to
  # do first; after that, the way back is there.
  newer_then_back() {
    left_in=$(named_data)
    if plain v1.1.0; then
      # It was running then, on its own vault, or it was an upgrade again.
      lacks /tmp/out 'This server runs v1.1.0 already' || test "$(sha256sum <"$(named_data)/rootwell.db")" = "${second}" || { echo "it went on with another vault: ${left_in}" >>/tmp/out; return 1; }
      none_new || { echo 'files of the way back stay' >>/tmp/out; return 1; }
    else
      holds /tmp/out 'going back from v1.1.0 to v1.0.0 was stopped half way: run sudo sh install.sh --back again first' && test "${left_in}" != "${d}/data" || return 1
    fi
    back
  }
  other_then_back() {
    half=no
    ! grep -qxF 'upgrade v1.0.0 v1.1.0' /etc/rootwell/last-step 2>/dev/null || ! grep -qF "${digest2}" /etc/rootwell/docker-compose.yml || half=yes
    if plain v1.2.0; then
      [ "${half}" = no ] || { echo 'it went over an upgrade that was not done' >>/tmp/out; return 1; }
    else holds /tmp/out 'the upgrade from v1.0.0 to v1.1.0 is not done: run its lines again, or go back to v1.0.0 (sudo sh install.sh --back)' || return 1; fi
    back
  }
  # Killed only after v1.1.0 was written down as done, the later release was
  # put over v1.1.0, and going back leads there.
  after_either() {
    case "$(cat /etc/rootwell/release) $(sed -n 1p /etc/rootwell/last-step)" in
      'v1.1.0 upgraded v1.0.0 v1.1.0') after_upgrade ;;
      'v1.1.0 back v1.2.0 v1.1.0 '*)
        running && grep -qF "${digest2}" "${S}/container" && test "$(sha256sum <"$(named_data)/rootwell.db")" = "${first}" && none_new && ! test -e "${S}/older-opened-newer" ;;
      *) after_back ;;
    esac
  }
  # The release that runs, by its own line, over an upgrade that changed nothing.
  upgrade_of_nothing() {
    upgraded
    cp /etc/rootwell/docker-compose.yml /etc/rootwell/docker-compose-v1.1.0.yml
    printf '%s\n' 'upgrade v1.1.0 v1.2.0' 'upgraded v1.0.0 v1.1.0' >/etc/rootwell/last-step
  }
  after_nothing() {
    test "$(cat /etc/rootwell/last-step)" = 'upgraded v1.0.0 v1.1.0' && running && none_new && test -f /etc/rootwell/docker-compose-v1.0.0.yml &&
      ! test -e /etc/rootwell/docker-compose-v1.1.0.yml && test "$(sha256sum <"${d}/data/rootwell.db")" = "${second}"
  }
  # A second upgrade, then the line of the release from before it: that one
  # starts it again where nothing had changed, and keeps its own way back.
  second_line() { plain v1.2.0; }
  before_then_back() {
    plain v1.1.0 || holds /tmp/out 'the upgrade from v1.1.0 to v1.2.0 is not done: run its lines again, or go back to v1.1.0 (sudo sh install.sh --back)' ||
      holds /tmp/out 'this server runs v1.2.0, newer than v1.1.0' || return 1
    back
  }
  after_second() {
    case "$(cat /etc/rootwell/release) $(sed -n 1p /etc/rootwell/last-step)" in
      'v1.2.0 upgraded v1.1.0 v1.2.0') running && none_new ;;
      'v1.1.0 back v1.2.0 v1.1.0 '*)
        running && grep -qF "${digest2}" "${S}/container" && test "$(sha256sum <"$(named_data)/rootwell.db")" = "${second}" && none_new && ! test -e "${S}/older-opened-newer" ;;
      *) after_back ;;
    esac
  }
  case "${part}" in
    killed-first) drill 'a first install' fresh first_line after_first ;;
    killed-upgrade)
      drill 'an upgrade' before_upgrade upgrade_line after_upgrade
      drill 'an upgrade, then a later release and back' before_upgrade upgrade_line after_either other_then_back
      drill 'a second upgrade, then the release from before it and back' upgraded second_line after_second before_then_back ;;
    killed-back)
      drill 'going back' before_back back_line after_back
      drill 'going back, then the newer release and back once more' upgraded back_line after_back newer_then_back
      drill 'the release that runs, after an upgrade that changed nothing' upgrade_of_nothing upgrade_line after_nothing ;;
  esac
  [ "${failed}" = 0 ] || exit 1
  echo "${part}: all cases pass"
  exit 0 ;;
esac

if [ "${full_disk}" = etc ]; then
  # No room for a first install's files: none is left there, and with room
  # the same line completes.
  fresh
  head -c 65536 /dev/zero >/etc/rootwell/fill 2>/dev/null || true
  if on_terminal v1.0.0 SAVED; then wrong 'a first install went on with /etc/rootwell full'; else ok 'a full /etc/rootwell stops a first install'; fi
  check 'it says so' holds /tmp/out '/etc/rootwell could not be written, so nothing was installed: make room there'
  check 'and leaves no file' test -z "$(find /etc/rootwell -type f ! -name fill)"
  rm /etc/rootwell/fill
  if on_terminal v1.0.0 SAVED; then ok 'with room, the same line completes'; else wrong 'with room, the first install failed'; cat /tmp/out; fi
  # No room for the new release's files: the release the server ran starts
  # again, on files that are whole.
  installed v1.0.0 "${digest1}"
  before=$(all_files)
  if plain v1.1.0; then wrong 'an upgrade went on with /etc/rootwell full'; else ok 'a full /etc/rootwell stops the upgrade'; fi
  check 'it says why, and that the old release runs' holds /tmp/out '/etc/rootwell could not be written, so nothing changed and Rootwell v1.0.0 runs again. Make room there'
  check 'and that is so' test "$(all_files)" = "${before}" -a -e "${S}/running"
  check 'nothing of the program for certificates is left either' no_helper
  # No room for that program: Rootwell is not even stopped.
  rm -f /etc/rootwell/*.new
  touch "${S}/big-helper"
  : >"${S}/calls"
  if plain v1.1.0; then wrong 'an upgrade went on with /usr/local/sbin full'; else ok 'a full /usr/local/sbin stops the upgrade'; fi
  check 'it says so' holds /tmp/out "${helper} could not be written, so nothing of Rootwell's was changed: make room there"
  check 'and that is so, too' test "$(all_files)" = "${before}" -a -e "${S}/running" -a "$(grep -c ' stop ' "${S}/calls")" = 0
  check 'and no half of it is left' no_helper
  [ "${failed}" = 0 ] || { cat /tmp/out; exit 1; }
  echo 'full /etc: all cases pass'
  exit 0
fi

if [ -n "${full_disk}" ]; then
  # A vault copy that cannot be made: nothing else changes, and the release
  # the server ran starts again.
  installed v1.0.0 "${digest1}" '' 1048576
  if on_terminal v1.1.0 ''; then wrong 'a full backup directory stopped the upgrade'; else ok 'a full backup directory stops the upgrade'; fi
  check 'it says the copy was not made and the old release runs' holds /tmp/out 'could not be copied'
  check 'it leaves no half copy' test -z "$(ls -A /srv/rootwell/backup)"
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
# What is to be done stands under a heading, in steps that begin with where
# each is done (ADR 0126). This SSH lets everything through, so three are left.
check 'what is left to do stands under a heading' holds /tmp/out '  Rootwell v1.0.0 runs. These steps open it:'
check 'in three steps, each with its place' test "$(steps)" = "1. ON YOUR OWN COMPUTER: connect
2. ON YOUR OWN COMPUTER: end the browser's warning
3. IN YOUR BROWSER: make your account"
check 'not one of them is lost above the heading' test "$(tr -d '\r' </tmp/out | grep -n 'These steps open it:' | cut -d: -f1)" -lt "$(tr -d '\r' </tmp/out | grep -n '^1\. ' | cut -d: -f1)"
# One line ends the browser's warning, and what it takes is Rootwell's authority
# out of its vault, in a file of root's that every account can read (ADR 0131).
the_authority() { # what every start and every line beside it leaves there
  [ "$(cat /etc/rootwell/rootwell-ca.pem 2>/dev/null)" = "$(printf '%s\n' '-----BEGIN CERTIFICATE-----' QVVUSE9SSVRZ '-----END CERTIFICATE-----')" ] &&
    [ "$(stat -c '%U:%G %a' /etc/rootwell/rootwell-ca.pem)" = 'root:root 644' ] && no_authority_left_beside
}
no_authority_left_beside() { ! test -e /etc/rootwell/rootwell-ca.pem.new; }
no_authority() { ! test -e /etc/rootwell/rootwell-ca.pem && no_authority_left_beside; }
check 'the authority lies where the line takes it from' the_authority
check 'it was asked for with no terminal, which would change its line ends' holds "${S}/calls" 'run --rm -T maintenance authority /data /key/instance.key'
check 'what a person does is encrypted already, and it says so' holds /tmp/out 'What you do in Rootwell is encrypted already, with or without this step.'
check 'the warning is what the step is about' holds /tmp/out 'One line ends the warning, once on each computer.'
# shellcheck disable=SC2016 # for the person's own shell to expand
check 'Windows has one line' holds /tmp/out ' cat /etc/rootwell/rootwell-ca.pem | Out-File -Encoding ascii $f; Import-Certificate $f -CertStoreLocation Cert:\CurrentUser\Root }'
# shellcheck disable=SC2016 # the same
check 'into a file of its own, not over one from before' holds /tmp/out '     & { $f = "$env:TEMP\rootwell-ca-$(Get-Random).pem"; ssh '
# shellcheck disable=SC2016 # the same
check 'macOS has one line' holds /tmp/out ' cat /etc/rootwell/rootwell-ca.pem >"$TMPDIR/rootwell-ca.pem" && security add-trusted-cert -r trustRoot -p ssl -k ~/Library/Keychains/login.keychain-db "$TMPDIR/rootwell-ca.pem"'
check 'the page that shows how to trust it is the one of this release' holds /tmp/out 'https://github.com/denyfirst/rootwell/blob/v1.0.0/docs/RECOVERY.md#trust-rootwells-certificate-authority'
check 'the long line that makes another link is not among them' lacks /tmp/out 'maintenance setup-code'

# What is no certificate alone goes into no file, and the step sends people to the
# page in place of a line that would take nothing. The install goes on.
for says in unknown silent words cut empty failed two more; do
  installed v1.0.0 "${digest1}" none
  echo "${says}" >"${S}/authority"
  echo old >/etc/rootwell/rootwell-ca.pem
  if on_terminal v1.0.0 ''; then ok "authority ${says}: the install completes"; else wrong "authority ${says}: the install failed"; cat /tmp/out; fi
  check "authority ${says}: no file, not the one from before either" no_authority
  check "authority ${says}: no line for it" lacks /tmp/out 'cat /etc/rootwell/rootwell-ca.pem'
  check "authority ${says}: the page and the fingerprint instead" test "$(tr -d '\r' </tmp/out | grep -cE '^     (AA:BB:CC:DD|https://github.com/denyfirst/rootwell/blob/v1.0.0/docs/RECOVERY.md#trust-rootwells-certificate-authority)$')" = 2
  check "authority ${says}: the setup link is still last" test "$(grep . /tmp/out | tail -n 1 | tr -d '\r')" = '  https://localhost:4180/setup#code=STANDIN-SETUP-CODE'
  check "authority ${says}: Rootwell runs" running
done

# An upgrade, the same line again and going back each leave the authority of the
# vault that Rootwell then runs on.
installed v1.0.0 "${digest1}"
if plain v1.0.0; then check 'the same line again brings the authority' the_authority; else wrong 'the same line again failed'; cat /tmp/out; fi
rm -f /etc/rootwell/rootwell-ca.pem
if plain v1.1.0; then check 'an upgrade brings the authority' the_authority; else wrong 'an upgrade failed'; cat /tmp/out; fi
check 'it says where the one line is, and not the steps again' test "$(tr -d '\r' </tmp/out | grep -c 'One line ends that, once on each computer: https://github.com/denyfirst/rootwell/blob/v1.1.0/docs/RECOVERY.md#trust-rootwells-certificate-authority')" = 1 -a -z "$(steps)"
echo unknown >"${S}/authority"
if (cd /work/v1.1.0 && sh "${install_sh}" --back) </dev/null >/tmp/out 2>&1; then check 'going back to a release without the command leaves none' no_authority; else wrong 'going back failed'; cat /tmp/out; fi
rm -f "${S}/authority"

# Bold helps on a terminal that has it. Nobody's settings, no terminal and
# NO_COLOR each leave plain text.
escape=$(printf '\033')
for with in 'TERM=xterm NO_COLOR=' 'TERM=xterm NO_COLOR=1' 'TERM=dumb NO_COLOR=' 'TERM= NO_COLOR='; do
  installed v1.0.0 "${digest1}" none
  (export "${with%% *}" "${with#* }" && on_terminal v1.0.0 '') || wrong "${with}: it failed"
  case "${with}" in
    'TERM=xterm NO_COLOR=')
      check "${with}: the heading is bold" holds /tmp/out "${escape}[1;36m"
      check "${with}: a line to run is green" holds /tmp/out "     ${escape}[32mssh -L 4180:127.0.0.1:4180 root@"
      check "${with}: so are the two that end the warning" test "$(grep -cF " cat /etc/rootwell/rootwell-ca.pem" /tmp/out)" = 2 -a "$(grep -F " cat /etc/rootwell/rootwell-ca.pem" /tmp/out | grep -cF "     ${escape}[32m")" = 2
      check "${with}: the fingerprint is bold" holds /tmp/out "     ${escape}[1mAA:BB:CC:DD${escape}[0m"
      check "${with}: rootwelld marks the link itself" lacks "${S}/calls" 'NO_COLOR' ;;
    *)
      check "${with}: nothing but text" lacks /tmp/out "${escape}["
      check "${with}: and rootwelld is told so" holds "${S}/calls" 'run --rm -e NO_COLOR=1 maintenance setup-code /data /key/instance.key' ;;
  esac
done
# sudo drops NO_COLOR, and keeps it in its own environment.
installed v1.0.0 "${digest1}" none
printf '\n' | (cd /work/v1.0.0 && TERM=xterm NO_COLOR=1 script -qec "env -u NO_COLOR sh ${install_sh} --version=v1.0.0; exit \$?" /dev/null) >/tmp/out 2>&1 || wrong 'NO_COLOR before sudo: it failed'
check 'NO_COLOR before sudo: nothing but text' lacks /tmp/out "${escape}["
check 'NO_COLOR before sudo: it did run' holds /tmp/out 'These steps open it:'
fresh
(export TERM=xterm NO_COLOR=1 && on_terminal v1.0.0 SAVED) || wrong 'a first install with NO_COLOR failed'
check 'rootwelld shows the recovery code without colours too' holds "${S}/calls" 'run --rm -e NO_COLOR=1 maintenance init /data /key/instance.key'
installed v1.0.0 "${digest1}" none
(export TERM=xterm && plain v1.0.0) || wrong 'with no terminal, it failed'
check 'with no terminal, nothing but text' lacks /tmp/out "${escape}["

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

# What fails after the vault and its key are there makes the code no less the one
# of that key, and it is not shown again: it is to be kept, never crossed out.
fresh
touch "${S}/fail-after-vault"
if on_terminal v1.0.0 SAVED; then wrong 'an init that failed was taken for done'; else ok 'an init that fails after the vault was made stops it'; fi
check 'the code is to be kept' holds /tmp/out 'Keep the recovery code shown above: it is the one of this key.'
check 'and not to be crossed out' lacks /tmp/out 'cross it out'
check 'it gives the line that goes on' test "$(tr -d '\r' </tmp/out | sed -n 's/^     \(sudo sh .*\)/\1/p')" = 'sudo sh install.sh --version=v1.0.0'
kept=$(sha256sum </etc/rootwell/key/instance.key)
rm "${S}/fail-after-vault"
if on_terminal v1.0.0 ''; then ok 'that line completes'; else wrong 'that line failed'; cat /tmp/out; fi
check 'with the same key, whose code it was' test "$(sha256sum </etc/rootwell/key/instance.key)" = "${kept}" -a "$(grep -c RW1- /tmp/out)" = 0
fresh
touch "${S}/fail-vault"
if on_terminal v1.0.0 SAVED; then wrong 'an install without a vault went on'; else ok 'a key without a vault stops it'; fi
check 'its code opens nothing, and it says so' holds /tmp/out 'a recovery code shown above opens nothing: cross it out'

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
for named in /srv/rootwell/data/key /srv/rootwell/backup/key /srv/rootwell; do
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
a slash at the end of the directory|ROOTWELL_DATA_DIR=/srv/rootwell/data/
a dot at the end of the directory|ROOTWELL_DATA_DIR=/srv/rootwell/data/.
the directory by way of another|ROOTWELL_DATA_DIR=/srv/rootwell/backup/../data
EOF
for named in KEY_DIR=/etc/rootwell/key/ BACKUP_DIR=/srv/rootwell//backup; do
  installed v1.0.0 "${digest1}"
  sed -i "s|^ROOTWELL_${named%%=*}=.*|ROOTWELL_${named}|" /etc/rootwell/.env
  before=$(all_files)
  if plain v1.1.0; then wrong "${named} was taken"; else ok "${named} is refused"; fi
  check 'it says which form it takes' holds /tmp/out "ROOTWELL_${named%%=*} in its shortest form"
  check 'nothing changed for that form' unchanged
done

# Docker Compose takes these names before docker-compose.yml.
for other in compose.yaml compose.yml; do
  installed v1.0.0 "${digest1}"
  printf 'services: {}\n' >"/etc/rootwell/${other}"
  before=$(all_files)
  if plain v1.1.0; then wrong "an upgrade beside a ${other} went on"; else ok "a ${other} in the installation is refused"; fi
  check "it says why for ${other}" holds /tmp/out "/etc/rootwell/${other} is there, and Docker Compose takes it in place of"
  check "nothing changed for ${other}" unchanged
done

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
check 'it says which service has other directories' holds /tmp/out 'gives the service rootwell other directories than /etc/rootwell/.env names'
check 'nothing changed for it' unchanged

# Nor may one put another file over the vault, or the vault somewhere else in
# the service alone: the maintenance service still has the directory .env names.
installed v1.0.0 "${digest1}"
echo '/data/rootwell.db /mnt/other/rootwell.db' >"${S}/mounts"
before=$(all_files)
if plain v1.1.0; then wrong 'an upgrade copied a vault another file is mounted over'; else ok 'a file mounted over the vault is refused'; fi
check 'nothing changed for that' unchanged
installed v1.0.0 "${digest1}"
echo '/vault /mnt/other' >"${S}/mounts"
touch "${S}/no-data"
before=$(all_files)
if plain v1.1.0; then wrong 'an upgrade copied a vault the service does not open'; else ok 'a service without the vault .env names is refused'; fi
check 'nothing changed for that either' unchanged
# Nor start another image: another release then, than the one written down.
installed v1.0.0 "${digest1}"
echo "ghcr.io/denyfirst/rootwell@${digest4}" >"${S}/image-from"
before=$(all_files)
if plain v1.1.0; then wrong 'an upgrade went on beside an override with another image'; else ok "an override with another image is refused"; fi
check 'it says so' holds /tmp/out "or another image than the release's"
check 'nothing changed for the other image' unchanged

# Where Docker itself is missing, all this is asked once it is installed.
if test -e /etc/os-release; then mv /etc/os-release /tmp/os-release; fi
printf 'ID=debian\nVERSION_ID="13"\n' >/etc/os-release
installed v1.0.0 "${digest1}"
echo /srv/elsewhere >"${S}/data-from"
touch "${S}/no-docker"
before=$(all_files)
if plain v1.1.0; then wrong 'without Docker, a vault mounted from elsewhere was not seen'; else ok 'a vault mounted from elsewhere is refused once Docker is installed'; fi
check 'it says which service then too' holds /tmp/out 'gives the service rootwell other directories than /etc/rootwell/.env names'
check 'and nothing changed then either' unchanged
installed v1.0.0 "${digest1}"
touch "${S}/no-docker"
if plain v1.0.0; then ok 'without Docker, the line of the release that ran installs it and starts'; else wrong 'without Docker, the line of the release that ran failed'; cat /tmp/out; fi
check 'and the release runs' running
rm /etc/os-release
if test -e /tmp/os-release; then mv /tmp/os-release /etc/os-release; fi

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
check 'it says that the code it showed is worth nothing' holds /tmp/out 'a recovery code shown above opens nothing: cross it out if you wrote it down'
check 'and gives the one line to run again' test "$(tr -d '\r' </tmp/out | grep . | tail -n 1)" = '     sudo sh install.sh --version=v1.0.0'
if on_terminal v1.0.0 SAVED; then ok 'run again, it completes'; else wrong 'run again after no SAVED, it failed'; cat /tmp/out; fi

# A server set up by hand first: a person's own lines stay, and what upgrades
# of an earlier vault did there leads nowhere from the new one.
fresh
mkdir -p /etc/rootwell
printf '# mine\nNOTE=mine\nROOTWELL_DATA_DIR=/srv/rootwell/data\nROOTWELL_KEY_DIR=/etc/rootwell/key\nROOTWELL_BACKUP_DIR=/srv/rootwell/backup\n' >/etc/rootwell/.env
chmod 0600 /etc/rootwell/.env
echo 'upgraded v0.9.0 v1.0.0' >/etc/rootwell/last-step
cp /work/v1.0.0/docker-compose.yml /etc/rootwell/docker-compose-v0.9.0.yml
if on_terminal v1.0.0 SAVED; then ok 'a first install over settings that are there completes'; else wrong 'a first install over settings that are there failed'; cat /tmp/out; fi
check "a person's own lines stay" test "$(grep -c -x -e '# mine' -e NOTE=mine /etc/rootwell/.env)" = 2 -a "$(grep -c ROOTWELL_ /etc/rootwell/.env)" = 5
check 'and so do the rights of the file' test "$(stat -c %a /etc/rootwell/.env)" = 600
if back; then wrong 'a new vault went back to a release it never had'; else ok 'a new vault has no release to go back to'; fi
check 'and it says so' holds /tmp/out 'no upgrade left an earlier release here'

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
# Another release would be placed after the wrong one.
installed v1.1.0 "${digest2}"
echo v1.0.0 >/etc/rootwell/release
before=$(all_files)
if plain v1.2.0; then wrong 'another release was placed after one that does not run'; else ok 'a release file that names another release than the one that runs is refused'; fi
check 'it says which one runs' holds /tmp/out '/etc/rootwell/release names v1.0.0, but this server starts v1.1.0: write that there'
check 'nothing changed for it' unchanged

# --- What was begun -------------------------------------------------------------------
# last-step says it, and the lines that would do something else are refused.
begun() { # an upgrade of v1.0.0 to v1.1.0, stopped before v1.1.0 started
  upgraded
  echo 'upgrade v1.0.0 v1.1.0' >/etc/rootwell/last-step
  echo v1.0.0 >/etc/rootwell/release
  before=$(all_files)
}
begun
for other in v1.2.0 v1.0.0; do
  if plain "${other}"; then wrong "${other} was put over an upgrade that was stopped"; else ok "${other} over an upgrade that was stopped is refused"; fi
  check 'it says which lines come first' holds /tmp/out 'the upgrade from v1.0.0 to v1.1.0 is not done: run its lines again, or go back to v1.0.0 (sudo sh install.sh --back)'
  check 'nothing changed for it' unchanged
done
if plain v1.1.0; then ok 'its own line finishes it'; else wrong 'its own line does not finish it'; cat /tmp/out; fi
check 'and says that it does' holds /tmp/out 'The upgrade from v1.0.0 to v1.1.0 was not done; finishing it'
check 'and what it left' holds /tmp/out "remove it: sudo rm ${b}/rootwell-before-v1.1.0.db"
check 'then it is done' test "$(cat /etc/rootwell/last-step)" = 'upgraded v1.0.0 v1.1.0' -a "$(cat /etc/rootwell/release)" = v1.1.0
if plain v1.2.0; then ok 'and a later release installs'; else wrong 'a later release failed after it'; cat /tmp/out; fi
begun
if back; then ok 'going back from an upgrade that was stopped completes'; else wrong 'going back from an upgrade that was stopped failed'; cat /tmp/out; fi
check 'to the release from before it' runs_the_first "${d}/data-v1.0.0"

# An upgrade stopped before its compose file changed nothing. The release that
# runs, started again by its own line, keeps its way back, and what was
# written down of the other one goes.
upgraded
cp /etc/rootwell/docker-compose.yml /etc/rootwell/docker-compose-v1.1.0.yml
printf '%s\n' 'upgrade v1.1.0 v1.2.0' 'upgraded v1.0.0 v1.1.0' >/etc/rootwell/last-step
if plain v1.1.0; then ok 'the release that runs starts again after an upgrade that changed nothing'; else wrong 'the release that runs did not start again'; cat /tmp/out; fi
check 'only what holds stays written down' test "$(cat /etc/rootwell/last-step)" = 'upgraded v1.0.0 v1.1.0'
if plain v1.1.0; then ok 'and once more'; else wrong 'it did not start once more'; cat /tmp/out; fi
if back; then ok 'and its own way back is there'; else wrong 'its own way back was lost'; cat /tmp/out; fi
check 'to the release from before that one' runs_the_first "${d}/data-v1.0.0"
installed v1.0.0 "${digest1}"
cp /etc/rootwell/docker-compose.yml /etc/rootwell/docker-compose-v1.0.0.yml
printf '%s\n' 'upgrade v1.0.0 v1.1.0' '' >/etc/rootwell/last-step
if plain v1.0.0; then ok 'so does the first release'; else wrong 'the first release did not start again'; cat /tmp/out; fi
check 'and then nothing is written down' test ! -e /etc/rootwell/last-step
if plain v1.2.0; then ok 'and another release installs'; else wrong 'another release failed'; cat /tmp/out; fi

# After a way back, the next line says which vault it goes on with, whether or
# not the way back could say so itself, and while an upgrade that came after
# it is finished.
left="What was saved under v1.1.0 is only in the vault it left, ${d}/data/rootwell.db"
upgraded
back || { wrong 'the way back failed'; cat /tmp/out; }
plain v1.0.0 || { wrong 'the release it went back to did not start again'; cat /tmp/out; }
check 'the release it went back to says where the newer vault is' holds /tmp/out "This server went back from v1.1.0 to v1.0.0, to the vault from before that upgrade. ${left}"
plain v1.1.0 || { wrong 'the newer release did not install again'; cat /tmp/out; }
check 'and so does an upgrade from there' holds /tmp/out "${left}"
printf '%s\n' 'upgrade v1.0.0 v1.1.0' "back v1.1.0 v1.0.0 ${d}/data-v1.0.0 ${d}/data" >/etc/rootwell/last-step
plain v1.1.0 || { wrong 'the upgrade from there was not finished'; cat /tmp/out; }
check 'and the line that finishes it' holds /tmp/out "${left}"
plain v1.1.0 || { wrong 'the newer release did not start again'; cat /tmp/out; }
check 'once it is done, it is not said again' lacks /tmp/out 'What was saved under'
upgraded
back || { wrong 'the way back failed'; cat /tmp/out; }
rm "${d}/data/rootwell.db"
plain v1.0.0 || { wrong 'the release it went back to did not start again'; cat /tmp/out; }
check 'nor of a vault that was removed' lacks /tmp/out 'What was saved under'

# A way back stopped before the older release's compose file: the newer one
# would go on with the vault from before the upgrade, and never say so.
upgraded
back || { wrong 'the way back to stop failed'; cat /tmp/out; }
cp /work/v1.1.0/docker-compose.yml /etc/rootwell/docker-compose.yml
echo v1.1.0 >/etc/rootwell/release
: >"${S}/calls"
before=$(all_files)
for other in v1.0.0 v1.1.0 v1.2.0; do
  if plain "${other}"; then wrong "${other} went on over a way back that was stopped"; else ok "${other} over a way back that was stopped is refused"; fi
  check 'it says which line comes first' holds /tmp/out 'going back from v1.1.0 to v1.0.0 was stopped half way: run sudo sh install.sh --back again first, then this'
  check 'nothing changed for that' unchanged
done
if back; then ok 'and that line finishes it'; else wrong 'that line does not finish it'; cat /tmp/out; fi
check 'on a vault restored once more' runs_the_first "${d}/data-v1.0.0-2"
check "and both others are named, the newer release's too" test "$(grep -c -e "sudo rm ${d}/data/rootwell.db$" -e "sudo rm ${d}/data-v1.0.0/rootwell.db$" /tmp/out)" = 2

# The same where the data directory has a name of its own: only what was
# written down says where the newer release's vault is.
upgraded
mv "${d}/data" "${d}/vault"
sed -i "s|^ROOTWELL_DATA_DIR=.*|ROOTWELL_DATA_DIR=${d}/vault|" /etc/rootwell/.env
back || { wrong 'the way back to stop failed'; cat /tmp/out; }
cp /work/v1.1.0/docker-compose.yml /etc/rootwell/docker-compose.yml
echo v1.1.0 >/etc/rootwell/release
if back; then ok 'a way back from a directory with a name of its own is finished too'; else wrong 'a way back from a directory with a name of its own was not finished'; cat /tmp/out; fi
check "and it still names the newer release's vault" holds /tmp/out "sudo rm ${d}/vault/rootwell.db"

# A way back stopped before its last file, then an upgrade to a later release
# stopped there too: the release file still names the release that was left.
upgraded
back || { wrong 'the way back to stop failed'; cat /tmp/out; }
echo v1.1.0 >/etc/rootwell/release
if plain v1.2.0; then ok 'a later release installs over that'; else wrong 'a later release failed over that'; cat /tmp/out; fi
check 'from the release that ran' holds /tmp/out 'Stopping Rootwell v1.0.0'
check 'and names the vault that going back left' holds /tmp/out "sudo rm ${d}/data/rootwell.db"
echo 'upgrade v1.0.0 v1.2.0' >/etc/rootwell/last-step
echo v1.1.0 >/etc/rootwell/release
: >"${S}/calls"
before=$(all_files)
if plain v1.1.0; then wrong "the older release was put over a newer one's vault"; else ok 'the release that was left is refused over both'; fi
check 'nothing changed for that one' unchanged
if back; then ok 'and going back works'; else wrong 'the way back was lost'; cat /tmp/out; fi
check 'to the release from before both' runs_the_first "${d}/data-v1.0.0-2"

# What was begun, unreadable; and the settings gone, after which the vault in
# the usual place may be the one a way back left.
for bad in nonsense 'upgrade v1.0.0' 'upgraded v1.0.0 latest' 'back v1.1.0 v1.0.0 /srv/a b /srv/c' "back v1.1.0 v1.0.0 ${d}/dat? /srv/c" 'upgrade v1.0.0 v1.1.0;'; do
  upgraded
  echo "${bad}" >/etc/rootwell/last-step
  before=$(all_files)
  if plain v1.2.0; then wrong "'${bad}' was taken for what was begun"; else ok "'${bad}' is refused as what was begun"; fi
  check 'it says which file' holds /tmp/out '/etc/rootwell/last-step does not hold what this script writes there'
  check 'nothing changed for that file' unchanged
done
upgraded
back || { wrong 'the way back failed'; cat /tmp/out; }
rm /etc/rootwell/.env
before=$(all_files)
if plain v1.1.0; then wrong 'it went on without the settings'; else ok 'without the settings, a server Rootwell ran on is refused'; fi
check 'it says that they are gone' holds /tmp/out "/etc/rootwell/.env, which names the vault's directory, is not there any more"
check 'nothing changed without them' test "$(all_files)" = "${before}"

# Each file is on the disk before the next, and all are before a release
# opens the vault: after a power cut, no old file is back beside a vault that a
# newer release opened. Some file systems do not sync a directory alone.
cat >/usr/sbin/mv <<'EOF'
#!/bin/sh
for last in "$@"; do :; done
echo "mv ${last}" >>/stub/order
exec /usr/bin/mv "$@"
EOF
cat >/usr/sbin/sync <<'EOF'
#!/bin/sh
if /usr/bin/test -e /stub/no-directory-sync && /usr/bin/test -d "${1:-}"; then exit 1; fi
if ! /usr/bin/test -f "${1:-}"; then echo "sync $*" >>/stub/order; fi
exec /usr/bin/sync "$@"
EOF
chmod 0755 /usr/sbin/mv /usr/sbin/sync
in_order() { # $1 what, $2 what a directory's sync shows as, then the files in the order they have to come
  what=$1 synced=$2
  shift 2
  for file in "$@"; do
    folder=${file%/*}
    echo "mv ${file}"
    if [ "${synced}" = each ]; then echo "sync ${folder}"; else echo 'sync '; fi
  done >/tmp/wanted
  echo up >>/tmp/wanted
  if sed -n '/^mv/,$p' "${S}/order" | sed '/^up$/q' | cmp -s - /tmp/wanted; then ok "$what"; else wrong "$what:"; cat "${S}/order"; fi
}
for synced in each all; do
  upgraded
  installed v1.0.0 "${digest1}"
  # shellcheck disable=SC2016 # for the stand-in to expand
  echo 'case "$(tail -n 1 /stub/calls)" in *" up -d "*) echo up >>/stub/order ;; esac' >"${S}/on-compose"
  [ "${synced}" = each ] || touch "${S}/no-directory-sync"
  plain v1.1.0 || { wrong 'an upgrade whose steps are written down failed'; cat /tmp/out; }
  in_order "an upgrade puts each file on the disk, then the next (${synced})" "${synced}" "${b}/rootwell-before-v1.1.0.db" \
    /etc/rootwell/docker-compose-v1.0.0.yml /etc/rootwell/last-step /etc/rootwell/docker-compose.yml /etc/rootwell/release \
    "${helper}" /etc/rootwell/rootwell-ca.pem
  rm "${S}/order"
  back || { wrong 'a way back whose steps are written down failed'; cat /tmp/out; }
  in_order "and so does going back (${synced})" "${synced}" /etc/rootwell/last-step /etc/rootwell/.env /etc/rootwell/docker-compose.yml /etc/rootwell/release \
    /etc/rootwell/rootwell-ca.pem
done
# So is a line that goes: it would be taken for begun once the file that
# shows otherwise is gone.
installed v1.0.0 "${digest1}"
rm -f "${S}/no-directory-sync"
cp /etc/rootwell/docker-compose.yml /etc/rootwell/docker-compose-v1.0.0.yml
printf '%s\n' 'upgrade v1.0.0 v1.1.0' '' >/etc/rootwell/last-step
cat >/usr/sbin/rm <<'EOF'
#!/bin/sh
for last in "$@"; do :; done
echo "rm ${last}" >>/stub/order
exec /usr/bin/rm "$@"
EOF
chmod 0755 /usr/sbin/rm
plain v1.0.0 || { wrong 'a start whose steps are written down failed'; cat /tmp/out; }
check 'what was written down of an upgrade that changed nothing goes from the disk too' test "$(sed -n '/^rm .*last-step$/{n;p;}' "${S}/order")" = 'sync /etc/rootwell'
/usr/bin/rm /usr/sbin/mv /usr/sbin/sync /usr/sbin/rm

# --- The number typed, against the image's own --------------------------------------------
# The compose file starts one image, and the image says which release it is.
# A number typed wrong was written down as the release this server runs, and
# the next upgrade placed after it.
wrong_number() { # in the folder of $1, --version=$2 is refused
  before=$(all_files)
  if (cd "/work/$1" && sh "${install_sh}" --version="$2") </dev/null >/tmp/out 2>&1; then wrong "$2 was taken in the folder of $1"; else ok "$2 is refused in the folder of $1"; fi
  check "it says that the files are $1's" holds /tmp/out "docker-compose.yml here starts $1, not $2; nothing of Rootwell's was changed"
  check 'and that is so' test "$(all_files)" = "${before}" -a -e "${S}/running"
}
installed v1.0.0 "${digest1}"
wrong_number v1.0.0 v1.1.0
wrong_number v1.1.0 v1.2.0
installed v1.1.0 "${digest2}"
wrong_number v1.1.0 v0.9.0
wrong_number v1.1.0 v1.2.0
if plain v1.0.0; then wrong 'an older release was taken after a wrong number'; else ok 'and the older release is still refused'; fi

installed v1.0.0 "${digest1}"
echo 24.0.7 >"${S}/engine"
before=$(all_files)
if plain v1.1.0; then wrong 'Docker 24 was taken'; else ok 'a Docker older than 25 is refused'; fi
check 'it says which it is' holds /tmp/out 'Docker 24.0.7 is older than 25'
check 'nothing changed for it' unchanged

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

# An image file that holds another image, or another release's.
mkdir -p /tmp/image
installed v1.0.0 "${digest1}"
before=$(all_files)
other_image() { # $1 what, holding digest $2 under the name of $3; it says $4
  printf '{"manifests":[{"digest":"%s","annotations":{"io.containerd.image.name":"ghcr.io/denyfirst/rootwell:%s"}}]}' "$2" "$3" >/tmp/image/index.json
  tar -cf /work/v1.1.0/image.tar -C /tmp/image index.json
  if (cd /work/v1.1.0 && sh "${install_sh}" --version=v1.1.0 --image=image.tar) </dev/null >/tmp/out 2>&1; then wrong "$1 was taken"; else ok "$1 is refused"; fi
  check "$1: it says so" holds /tmp/out "$4"
  check "$1: nothing changed" unchanged
}
other_image 'an image file that holds another image' "${digest3}" v1.1.0 'image.tar does not hold the image docker-compose.yml starts'
other_image 'an image file of another release' "${digest2}" v1.2.0 'image.tar is not the image of v1.1.0'

# The image file, changed after it was checked and before Docker loads it.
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
if from_file no </dev/null; then wrong 'an install from a file went on without SAVED'; else ok 'an install from a file stops without SAVED'; fi
check 'the line to run again names the file' test "$(tr -d '\r' </tmp/out | sed -n 's/^     \(sudo sh .*\)/\1/p')" = 'sudo sh install.sh --version=v1.1.0 --image=image.tar'
no_docker
mkdir -p /etc/docker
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
check 'and nothing is named to remove' lacks /tmp/out 'sudo rm'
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
check 'but says why' holds /tmp/out 'The setup link is shown on a terminal only'
check 'and gives the line that makes one, last' test "$(grep . /tmp/out | tail -n 1)" = '     cd /etc/rootwell && sudo docker compose stop rootwell && sudo docker compose run --rm maintenance setup-code /data /key/instance.key; sudo docker compose up -d rootwell'
check 'and makes none' lacks "${S}/calls" setup-code

# --- An upgrade removes the images nothing uses ----------------------------------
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
for old in v0.9.0 v0.9.0-rc1; do cp /etc/rootwell/docker-compose.yml "/etc/rootwell/docker-compose-${old}.yml"; done
cp /etc/rootwell/docker-compose.yml /etc/rootwell/docker-compose-mine.yml
ln -s /etc/rootwell/docker-compose-mine.yml /etc/rootwell/docker-compose-v0.8.0.yml
mkdir -p /tmp/elsewhere
echo keep >/tmp/elsewhere/file
ln -s /tmp/elsewhere/file "${b}/rootwell-before-v0.8.0.db"
for other in rootwell-before-very-old.db rootwell-backup-20261218.rwb notes.txt; do echo keep >"${b}/${other}"; done
if plain v1.1.0; then ok 'an upgrade completes'; else wrong 'an upgrade failed'; cat /tmp/out; fi
check 'it kept its own copy of the vault' cmp -s /srv/rootwell/data/rootwell.db "${b}/rootwell-before-v1.1.0.db"
check 'and no unfinished one' test -z "$(find "${b}" /etc/rootwell -name '*.part' -o -name '*.new')"
check 'it removed the copies earlier upgrades made' test ! -e "${b}/rootwell-before-v0.9.0.db" -a ! -e "${b}/rootwell-before-v0.9.0-rc1.db"
check 'it left a link, its target and other files' test -L "${b}/rootwell-before-v0.8.0.db" -a -f /tmp/elsewhere/file -a -f "${b}/rootwell-before-very-old.db" -a -f "${b}/rootwell-backup-20261218.rwb" -a -f "${b}/notes.txt"
check 'and the compose files earlier upgrades kept, but no link and no other file' test "$(cd /etc/rootwell && echo docker-compose*)" = 'docker-compose-mine.yml docker-compose-v0.8.0.yml docker-compose-v1.0.0.yml docker-compose.yml'
check 'it says how to remove its own copy' holds /tmp/out "sudo rm ${b}/rootwell-before-v1.1.0.db"
check 'it runs the new release' test "$(cat /etc/rootwell/release)" = v1.1.0 -a -f /etc/rootwell/docker-compose-v1.0.0.yml
check 'the new release runs' running

installed v1.0.0 "${digest1}"
head -c 100 /dev/urandom >"${b}/rootwell-before-v0.9.0.db"
touch "${S}/fail-start"
if plain v1.1.0; then wrong 'an upgrade whose release did not start passed'; else ok 'an upgrade whose release does not start stops'; fi
check 'it names the copy to go back from' holds /tmp/out "on the copy from before (${b}/rootwell-before-v1.1.0.db): sudo sh install.sh --back"
check 'it removed no earlier copy' test -f "${b}/rootwell-before-v0.9.0.db"
# The next release over one that did not start would put the release that
# worked out of reach.
if plain v1.2.0; then wrong 'a release was put over one that did not start'; else ok 'a release over one that did not start is refused'; fi
check 'it leads back first' holds /tmp/out 'the upgrade from v1.0.0 to v1.1.0 is not done: run its lines again, or go back to v1.0.0'
if plain v1.1.0; then wrong 'a release that does not start passed the second time'; else ok 'its own line again fails as before'; fi
check 'and names the way back once more' holds /tmp/out "on the copy from before (${b}/rootwell-before-v1.1.0.db): sudo sh install.sh --back"
rm "${S}/fail-start"
if back; then ok 'and that line goes back'; else wrong 'that line does not go back'; cat /tmp/out; fi
check 'to the release from before' test "$(cat /etc/rootwell/release)" = v1.0.0 -a -e "${S}/running"

# A container that Docker cannot start at all: the same words.
installed v1.0.0 "${digest1}"
touch "${S}/fail-up"
if plain v1.1.0; then wrong 'an upgrade Docker could not start passed'; else ok 'an upgrade Docker cannot start stops'; fi
check 'it too names the way back' holds /tmp/out "on the copy from before (${b}/rootwell-before-v1.1.0.db): sudo sh install.sh --back"
installed v1.0.0 "${digest1}"
touch "${S}/fail-up"
if plain v1.0.0; then wrong 'a release Docker could not start passed'; else ok 'a release Docker cannot start stops'; fi
check 'it says where to look' holds /tmp/out 'install stopped: Rootwell v1.0.0 did not start; see: '
upgraded
touch "${S}/fail-up"
if back; then wrong 'a way back Docker could not start passed'; else ok 'a way back Docker cannot start stops'; fi
check 'it says so in its own words' holds /tmp/out 'install stopped: Rootwell v1.0.0 did not start on the restored vault; see: '
fresh
# shellcheck disable=SC2016 # for the stand-in to expand
echo 'case "$(tail -n 1 /stub/calls)" in *" setup-code "*) touch /stub/fail-up ;; esac' >"${S}/on-compose"
if on_terminal v1.0.0 SAVED; then wrong 'a first install Docker could not start after its link passed'; else ok 'a first install Docker cannot start after its link stops'; fi
check 'and it does not end without a word' holds /tmp/out 'install stopped: Rootwell did not start again; see: '

# Something else holds the vault, such as a maintenance command in another
# terminal: a copy made meanwhile could hold half of what it writes.
installed v1.0.0 "${digest1}"
before=$(all_files)
flock /srv/rootwell/data/rootwell.db sleep.real 60 &
holder=$!
until ! flock -n /srv/rootwell/data/rootwell.db true; do sleep.real 0.1; done
if plain v1.1.0; then wrong 'a vault something else writes to was copied'; else ok 'a vault something else holds stops the upgrade'; fi
check 'it says so, and that the release runs again' holds /tmp/out 'something else on this server holds the vault open, such as a maintenance command in another terminal, so nothing changed and Rootwell v1.0.0 runs again'
check 'and that is so' test "$(all_files)" = "${before}" -a -e "${S}/running"
pkill -P "${holder}" 2>/dev/null || kill "${holder}"
wait "${holder}" 2>/dev/null || true
if plain v1.1.0; then ok 'and once it is let go, the upgrade completes'; else wrong 'the upgrade failed once it was let go'; cat /tmp/out; fi

# A link where the unfinished copy goes is replaced, not written through; and
# a folder a killed run left in /var/tmp goes, but no other.
installed v1.0.0 "${digest1}"
mkdir -p /tmp/elsewhere /var/tmp/rootwell-install.abcdefghij /var/tmp/rootwell-install.mine
echo keep >/tmp/elsewhere/file
ln -s /tmp/elsewhere/file "${b}/rootwell-before-v1.1.0.db.part"
plain v1.1.0 || { wrong 'an upgrade beside a link for its copy failed'; cat /tmp/out; }
check 'the copy is not written through a link' test "$(cat /tmp/elsewhere/file)" = keep -a ! -L "${b}/rootwell-before-v1.1.0.db"
check 'and it is the vault' cmp -s /srv/rootwell/data/rootwell.db "${b}/rootwell-before-v1.1.0.db"
check 'what a killed run left in /var/tmp is gone, and only that' test ! -e /var/tmp/rootwell-install.abcdefghij -a -d /var/tmp/rootwell-install.mine
rmdir /var/tmp/rootwell-install.mine

# An upgrade stopped while it copied the vault, and given up: the release the
# server runs starts again, and no half copy of the vault is left lying about.
installed v1.0.0 "${digest1}"
echo half >"${b}/rootwell-before-v1.1.0.db.part"
before=$(all_files)
if back; then wrong 'it went back over an unfinished upgrade'; else ok 'going back over an unfinished upgrade is refused'; fi
check 'nothing changed for it' unchanged
echo whole >"${b}/rootwell-before-v1.2.0.db"
if plain v1.0.0; then ok 'the release from before starts again'; else wrong 'the release from before did not start again'; cat /tmp/out; fi
check 'the half copy is gone, and a whole one of an upgrade that changed nothing' test -z "$(ls -A "${b}")"
upgraded
echo half >"${b}/rootwell-before-v1.2.0.db.part"
before=$(all_files)
if back; then ok 'an upgrade to v1.2.0 that changed nothing is not in the way back'; else wrong 'it did not go back past an unfinished upgrade'; cat /tmp/out; fi
check 'to the release from before the one that was done' runs_the_first "${d}/data-v1.0.0"
check 'and the half copy is gone' test "$(ls "${b}")" = rootwell-before-v1.1.0.db

# --- Going back ---------------------------------------------------------------------------
upgraded
printf 'services: {}\n' >/etc/rootwell/docker-compose.override.yml
# An older install.sh kept one of these for each upgrade.
for other in v0.9.0 v1.0.0-rc3 v1.2.0; do sed "s/${digest2}/${digest4}/" /etc/rootwell/docker-compose.yml >"/etc/rootwell/docker-compose-${other}.yml"; done
if back; then ok 'going back completes'; else wrong 'going back failed'; cat /tmp/out; fi
check 'the release from before runs on the vault from before' runs_the_first "${d}/data-v1.0.0"
check "it was restored by that release, with the installation's override" test "$(cat "${S}/restored-by")" = 1 -a "$(grep -c -- '-f docker-compose-v1.0.0.yml -f docker-compose.override.yml run' "${S}/calls")" = 1
check 'the directory is private to the same user' test "$(stat -c '%a %u' "${d}/data-v1.0.0")" = "700 $(stat -c %u "${d}/data")"
check 'the settings file keeps its rights' test "$(stat -c %a /etc/rootwell/.env)" = 640
check "the newer release's vault stays, and it says where" test "$(sha256sum <"${d}/data/rootwell.db")" = "${second}" -a "$(grep -c "sudo rm ${d}/data/rootwell.db$" /tmp/out)" = 1
rm /etc/rootwell/docker-compose-v0.9.0.yml /etc/rootwell/docker-compose-v1.0.0-rc3.yml
before=$(all_files)
if back; then ok 'the same line again starts what it went back to'; else wrong 'the same line again failed'; cat /tmp/out; fi
check 'it says so, and names the vault that stays' test "$(grep -c -e 'went back to v1.0.0 already' -e "sudo rm ${d}/data/rootwell.db$" /tmp/out)" = 2
check 'and changed no file' test "$(all_files)" = "${before}" -a -e "${S}/running"

# Upgraded once more, to the next release, and back once more: another new
# directory, and the copy of the first upgrade is not in the way.
if (cd /work/v1.2.0 && sh "${install_sh}" --version=v1.2.0) </dev/null >/tmp/out 2>&1; then ok 'after going back, a later release installs'; else wrong 'an upgrade after going back failed'; cat /tmp/out; fi
check 'the copy of the first upgrade is gone' test "$(ls "${b}")" = rootwell-before-v1.2.0.db
if back; then ok 'and going back once more completes'; else wrong 'going back once more failed'; cat /tmp/out; fi
check 'on a directory of its own' runs_the_first "${d}/data-v1.0.0-2"
check 'it names both vaults that stay' test "$(grep -c 'sudo rm .*/rootwell.db$' /tmp/out)" = 2
if plain v1.1.0; then ok 'the release it left installs again'; else wrong 'the release it left did not install again'; cat /tmp/out; fi
if back; then ok 'and is left again'; else wrong 'it was not left again'; cat /tmp/out; fi
check 'for the same vault' runs_the_first "${d}/data-v1.0.0-3"

# What an older upgrade left does not make it go back a second release.
upgraded
older_leftovers
if back && back; then ok 'going back twice completes'; else wrong 'going back twice failed'; cat /tmp/out; fi
check 'it stays with the release from before the upgrade' runs_the_first "${d}/data-v1.0.0"
check 'and says that it is there already' holds /tmp/out 'went back to v1.0.0 already'
check 'with no other vault made' test "$(cd "${d}" && echo data*)" = 'data data-v1.0.0'
if plain v1.0.0; then ok 'the line of that release starts it again'; else wrong 'the line of that release failed'; cat /tmp/out; fi
check 'and removes nothing going back left' test -f "${b}/rootwell-before-v1.1.0.db" -a -f "${b}/rootwell-before-v1.0.0.db" -a -f /etc/rootwell/docker-compose-v0.9.0.yml

# A backup restored by hand since, into a directory of its own, does not make
# it go back a second release; nor does a directory's name say it went back.
upgraded
older_leftovers
back || { wrong 'the way back failed'; cat /tmp/out; }
mv "${d}/data-v1.0.0" "${d}/data-20261222T101112Z"
sed -i "s|^ROOTWELL_DATA_DIR=.*|ROOTWELL_DATA_DIR=${d}/data-20261222T101112Z|" /etc/rootwell/.env
if back; then ok 'going back after a backup was restored by hand completes'; else wrong 'going back after a backup was restored by hand failed'; cat /tmp/out; fi
check 'it stays with the release it went back to' runs_the_first "${d}/data-20261222T101112Z"
installed v1.0.0 "${digest1}"
mv "${d}/data" "${d}/data-v1.1.0"
sed -i "s|^ROOTWELL_DATA_DIR=.*|ROOTWELL_DATA_DIR=${d}/data-v1.1.0|" /etc/rootwell/.env
first=$(sha256sum <"${d}/data-v1.1.0/rootwell.db")
plain v1.1.0 || { wrong 'an upgrade in a directory named as a release failed'; cat /tmp/out; }
if back; then ok 'a directory named as the release does not stand for going back'; else wrong 'a directory named as the release was taken for going back'; cat /tmp/out; fi
check 'the release from before runs' runs_the_first "${d}/data-v1.0.0"

# The lines that remove a vault: never the one in use, by whatever path, nor
# anything else that lies beside a vault.
installed v1.0.0 "${digest1}"
mkdir "${d}/data-disk" "${d}/data-old"
ln "${d}/data/rootwell.db" "${d}/data-disk/rootwell.db"
echo other >"${d}/data-old/rootwell.db"
echo key >"${d}/data-old/instance.key"
plain v1.0.0 || { wrong 'the release beside other directories did not start'; cat /tmp/out; }
check 'the vault in use is not named under its other path' lacks /tmp/out data-disk
check 'of another one, only the vault is named' test "$(grep -c 'sudo rm' /tmp/out)" = 1 -a "$(grep -c "sudo rm ${d}/data-old/rootwell.db$" /tmp/out)" = 1
upgraded
mkdir -p "${d}/data-v1.0.0 copy" "${d}/data/backup"
echo other >"${d}/data-v1.0.0 copy/rootwell.db"
mv "${b}"/* "${d}/data/backup/"
sed -i "s|^ROOTWELL_BACKUP_DIR=.*|ROOTWELL_BACKUP_DIR=${d}/data/backup|" /etc/rootwell/.env
if back; then ok 'going back with the backups inside the old directory completes'; else wrong 'going back with the backups inside the old directory failed'; cat /tmp/out; fi
check 'of a directory that holds the backups, only the vault is named' test "$(grep -c 'sudo rm' /tmp/out)" = 1 -a "$(grep -c "sudo rm ${d}/data/rootwell.db$" /tmp/out)" = 1
check 'and a name with a space is in no line' holds /tmp/out 'under a name this script writes no line for'
upgraded
mkdir -p /tmp/elsewhere
mv "${d}/data" /tmp/elsewhere/vault
ln -s /tmp/elsewhere/vault "${d}/data"
if back; then ok 'going back from a linked directory completes'; else wrong 'going back from a linked directory failed'; cat /tmp/out; fi
check 'of a link, the vault behind it is named' test "$(grep -c 'sudo rm' /tmp/out)" = 1 -a "$(grep -c 'sudo rm /tmp/elsewhere/vault/rootwell.db$' /tmp/out)" = 1
check 'and the restored one runs' runs_the_first "${d}/data-v1.0.0"
rm -rf "${d}/data" /tmp/elsewhere

# Going back stopped between its last two files, and the newer release put in
# place then: the way back from that one is still there.
upgraded
back || { wrong 'the way back to stop failed'; cat /tmp/out; }
echo v1.1.0 >/etc/rootwell/release
if plain v1.1.0; then ok 'the newer release installs over a way back that was stopped'; else wrong 'the newer release failed over a way back that was stopped'; cat /tmp/out; fi
check 'it upgraded the release that ran' holds /tmp/out 'Stopping Rootwell v1.0.0'
if back; then ok 'and going back still works'; else wrong 'the way back was lost'; cat /tmp/out; fi
check 'to the same vault' runs_the_first "${d}/data-v1.0.0-2"

refused_back() { # $1 what, $2 what it says
  before=$(all_files)
  if back; then wrong "$1: it went back"; else ok "$1: refused"; fi
  check "$1: it says why" holds /tmp/out "$2"
  check "$1: nothing changed, and Rootwell runs" unchanged
}
upgraded
rm "${b}/rootwell-before-v1.1.0.db"
refused_back 'the copy is gone' "${b}/rootwell-before-v1.1.0.db, is not there any more, so v1.0.0 has no vault to go back to"
installed v1.1.0 "${digest2}"
refused_back 'never upgraded' 'no upgrade left an earlier release here'
upgraded
rm /etc/rootwell/release
refused_back 'the release is unknown' '/etc/rootwell/release does not say which release this server runs'
# The data directory is a link in the key directory that leads out of it, so
# only what would be made beside it lies there.
upgraded
ln -s "${d}/data" /etc/rootwell/key/data
sed -i 's|^ROOTWELL_DATA_DIR=.*|ROOTWELL_DATA_DIR=/etc/rootwell/key/data|' /etc/rootwell/.env
refused_back 'the vault would go into the key directory' '/etc/rootwell/key/data-v1.0.0, where the vault would go, overlap where their links lead'
upgraded
mkdir -p "${d}/data-v1.0.0"
echo another >"${d}/data-v1.0.0/file"
if back; then ok 'a directory that is there already does not stop it'; else wrong 'a directory that is there already stopped it'; cat /tmp/out; fi
check 'the vault went beside it' runs_the_first "${d}/data-v1.0.0-2"
check 'and it was left alone' test "$(ls -A "${d}/data-v1.0.0")" = file
upgraded
if back --version=v1.0.0; then wrong 'going back took a number'; else ok 'going back takes no number'; fi

# What fails after Rootwell stopped: it starts again, on what it had.
upgraded
touch "${S}/fail-restore"
before=$(all_files)
if back; then wrong 'a copy that does not open was passed over'; else ok 'a copy that does not open stops it'; fi
check 'it says that nothing changed' holds /tmp/out 'the copy could not be restored, so nothing changed and Rootwell v1.1.0 runs again'
check 'and that is so' test "$(all_files)" = "${before}" -a -e "${S}/running"

# The image of the release from before is gone here, and cannot be fetched.
upgraded
# shellcheck disable=SC2016 # for the stand-in to expand
echo 'kill "${PPID}"' >"${S}/on-pull"
before=$(all_files)
if back; then wrong 'a failed pull was passed over'; else ok 'an image that cannot be fetched stops it'; fi
check 'before Rootwell was stopped' test "$(all_files)" = "${before}" -a -e "${S}/running" -a "$(grep -c ' stop ' "${S}/calls")" = 0

[ "${failed}" = 0 ] || exit 1
echo 'all cases pass'
