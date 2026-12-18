#!/bin/sh
# Runs install.sh as root against a stand-in Docker, in throwaway containers
# of the Dockerfile's pinned Go image, and checks what it does: the recovery
# code and the setup link reach a terminal only, the key stays apart from the
# data and the backups by where the paths lead, a start counts only by the
# lines written after it, a vault copy that cannot be made leaves the old
# release running, an upgrade keeps only its own copy, and a first install
# stopped before its setup link gives the link when run again (review of 16
# December 2026, A-F1, A-F3, A-F4, E-F5).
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
cat >/usr/bin/docker <<'EOF'
#!/bin/sh
S=/stub
echo "docker $*" >>"${S}/calls"
emit() { printf '%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)" "$1" >>"${S}/out"; }
setting() { sed -n "s/^$1=//p" /etc/rootwell/.env | tail -n 1; }
case "$1" in
  version) echo 27.5.1; exit 0 ;;
  pull) echo "$3" >>"${S}/images"; exit 0 ;;
  load) exit 0 ;;
  image)
    case "$2" in
      inspect) grep -qxF "$3" "${S}/images" 2>/dev/null; exit ;;
      prune) exit 0 ;;
    esac ;;
  compose) shift ;;
  *) echo "stand-in docker: $*" >&2; exit 2 ;;
esac
case "$1" in
  version) exit 0 ;;
  up)
    image=$(sed -n 's/^[[:space:]]*image:[[:space:]]*//p' docker-compose.yml)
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
  ps) test -e "${S}/running" && echo rootwell; exit 0 ;;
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
  rm -rf /etc/rootwell /srv/rootwell/data /srv/rootwell/key /srv/elsewhere /tmp/elsewhere "${S}"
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
