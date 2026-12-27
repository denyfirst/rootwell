#!/bin/sh
# Checks the SSH lines install.sh prints against OpenSSH itself, in throwaway
# containers of the systems install.sh installs Docker on: install.sh asks
# sshd what the person's account may forward, and the lines it prints, run as
# a person pastes them, pass sshd -t, let that account reach Rootwell's port
# over a real SSH connection, change nothing else for it, and nothing at all
# for any other account (review of 16 December 2026, E-F6; ADR 0105). So do
# the lines for a server whose SSH reads no files of /etc/ssh/sshd_config.d,
# put where install.sh says, and what docs/install.md says of a key's own
# limits (RE-B7; ADR 0120). Where SSH has rules that may go by where a connection
# comes from, the lines hold for that connection alone, and nothing changes for
# any other place (ADR 0125).
#
#   sh scripts/test-ssh-rule.sh
#
# It needs Docker and the network, to install OpenSSH in the containers from
# their own archives. The cases run only inside the containers it starts.
set -eu

if [ "${1:-}" != --inside ]; then
  here=$(cd "$(dirname "$0")" && pwd)
  # Ubuntu 24.04 and Debian 13, by digest.
  for image in \
    ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18 \
    debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2; do
    docker run --rm -e ROOTWELL_SSH_DRILL=1 -v "${here}:/scripts:ro" "${image}" \
      sh /scripts/test-ssh-rule.sh --inside
  done
  exit 0
fi

# --- Inside a throwaway container only ----------------------------------------
if [ "${ROOTWELL_SSH_DRILL:-}" != 1 ] || ! test -f /.dockerenv || [ "$(id -u)" != 0 ]; then
  echo "the cases run only as root in the containers this script starts" >&2
  exit 1
fi
for name in sudo sshd; do
  if command -v "${name}" >/dev/null 2>&1; then
    echo "this container has ${name} already" >&2
    exit 1
  fi
done
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends openssh-server openssh-client >/dev/null
system=$(sed -n 's/^PRETTY_NAME="\(.*\)"$/\1/p' /etc/os-release)
echo "${system}, $(ssh -V 2>&1)"

# A person pastes the lines with sudo, and reloads SSH with systemctl; here
# root runs them as they are, and the daemon is started again instead. The
# stand-in systemctl knows the services this system's own package brought.
printf '#!/bin/sh\nexec "$@"\n' >/usr/local/bin/sudo
cat >/usr/local/bin/systemctl <<'END'
#!/bin/sh
if [ "$1" = cat ]; then test -e "${UNITS:-/usr/lib/systemd/system}/$2"; exit; fi
echo "systemctl $*" >>/tmp/systemctl
# With /tmp/real there, as for install.sh's own change: SSH is really told.
test -e /tmp/real || exit 0
pid=$(cat /run/sshd.pid 2>/dev/null)
case "$1" in
  is-active) test ! -e /tmp/ssh-dies && kill -0 "${pid}" ;;
  reload | reload-or-restart) kill -HUP "${pid}" ;;
esac
END
chmod 0755 /usr/local/bin/sudo /usr/local/bin/systemctl
mkdir -p /run/sshd
cp /etc/ssh/sshd_config /tmp/sshd_config.shipped

# Two accounts with keys; a stand-in for Rootwell's port, which answers with
# an SSH banner, and a second address only an account allowed it may reach.
mkdir -p /root/.ssh
ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id
for who in alice bob; do
  useradd -m -s /bin/sh "${who}"
  usermod -p '*' "${who}"
  install -d -m 0700 -o "${who}" "/home/${who}/.ssh"
  install -m 0600 -o "${who}" /root/.ssh/id.pub "/home/${who}/.ssh/authorized_keys"
done
# From 9.8 on sshd refuses for a while whoever often connects and does not sign
# in, which is what a look at a port does. These cases are many of those in a few
# seconds, so neither server here keeps such a count.
patient=''
if /usr/sbin/sshd -T | grep -q '^persourcepenalties '; then patient=-oPerSourcePenalties=no; fi
/usr/sbin/sshd ${patient} -o ListenAddress=127.0.0.1 -p 4180 -o PidFile=/run/rootwell-port.pid

# install.sh's own functions, as it defines them.
eval "$(awk '/^(connection|person|unanswered|ssh_service|takes_files|blocks|go_by|forwarding|open_ssh)\(\) \{$/ { p = 1 } p { print } p && /^}$/ { p = 0 }' /scripts/install.sh)"

failed=0
ok() { echo "ok    $1"; }
wrong() { echo "WRONG: $1"; failed=1; }
check() { # check "what" command...: the command must succeed
  said=$1
  shift
  if "$@"; then ok "${said}"; else wrong "${said}"; fi
}
reach() { # yes or no: account $1 reaches $2
  if reaches "$1" "$2"; then echo yes; else echo no; fi
}

serve() { # the server's SSH, on port 2222, with the configuration as it is now
  if test -f /run/sshd.pid; then
    pid=$(cat /run/sshd.pid)
    kill "${pid}" 2>/dev/null || true
    while kill -0 "${pid}" 2>/dev/null; do sleep 0.1; done
    rm -f /run/sshd.pid
  fi
  /usr/sbin/sshd ${patient} -p 2222
}
setup() { # the shipped configuration, then the lines $1 at its end
  cp "${shipped:-/tmp/sshd_config.shipped}" /etc/ssh/sshd_config
  printf '%b' "$1" >>/etc/ssh/sshd_config
  rm -f /etc/ssh/sshd_config.d/00-0-*.conf /tmp/systemctl
  serve
}
effective() { # what sshd applies to account $1 connecting as these cases do, or from $2 to port $3 of $4
  /usr/sbin/sshd -T -C "user=$1,host=${2:-127.0.0.1},addr=${2:-127.0.0.1},laddr=${4:-127.0.0.1},lport=${3:-2222}" | sort
}
reaches() { # account $1, connected from ${place} where one is named, opens a channel to $2
  timeout 5 ssh ${place:+-b "${place}"} -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -i /root/.ssh/id -p 2222 "$1@127.0.0.1" -W "$2" </dev/null 2>/dev/null | head -c 8 | grep -q '^SSH-2.0'
}
reaches_shell() { # account $1 signs in and runs a command
  [ "$(timeout 5 ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -i /root/.ssh/id -p 2222 "$1@127.0.0.1" echo hello </dev/null 2>/dev/null)" = hello ]
}
ask() { # run install.sh's check for alice, connected as these cases do
  SUDO_USER=alice SSH_CONNECTION='127.0.0.1 50000 127.0.0.1 2222'
  export SUDO_USER SSH_CONNECTION
  account=$(person)
  forwarding >/tmp/said
}
paste() { # run the lines install.sh printed, as a person pastes them
  sed -n 's/^  //p' /tmp/said >/tmp/paste
  test "$(wc -l </tmp/paste)" = 2 && sh -e /tmp/paste >/dev/null && serve
}
itself() { # what install.sh does after a yes, with the real SSH told to read it
  [ "${fix}" = yes ] || return 1
  touch /tmp/real
  done=no
  if open_ssh; then done=yes; fi
  rm -f /tmp/real
  [ "${done}" = yes ] && test -s "${rule}" && ! test -e "${rule}.new"
}
by_hand() { # put the lines install.sh printed where it says, then run its last one
  sed -n 's/^  //p' /tmp/said | grep -v '^sudo ' >/tmp/block
  sed -n 's/^  //p' /tmp/said | grep '^sudo ' >/tmp/paste
  test "$(wc -l </tmp/paste)" = 1 || return 1
  awk 'NR == FNR { block = block $0 "\n"; next }
    !put && tolower($0) ~ /^[ \t]*match[ \t]/ { printf "%s", block; put = 1 }
    { print }
    END { if (!put) printf "%s", block }' /tmp/block /etc/ssh/sshd_config >/tmp/sshd_config.edited
  cat /tmp/sshd_config.edited >/etc/ssh/sshd_config
  sh -e /tmp/paste >/dev/null && serve
}
only() { # only settings among $1 differ between effective files $2 and $3
  for key in $(diff "$2" "$3" | sed -n 's/^[<>] \([a-z0-9]*\) .*/\1/p' | sort -u); do
    case " $1 " in *" ${key} "*) ;; *) echo "  ${key} changed too" >&2; return 1 ;; esac
  done
}

# case "what" "lines at the end of the shipped configuration" "settings
# that may change for alice" "whether alice keeps another address" "hand, for
# a server whose SSH takes no file of its own, or itself, for the same change
# made by install.sh after a yes"
case_of() {
  what=$1
  setup "$2"
  effective alice >/tmp/alice.before
  effective bob >/tmp/bob.before
  bob=$(reach bob 127.0.0.1:4180)
  check "${what}: alice is refused before" test "$(reach alice 127.0.0.1:4180)" = no
  ask
  check "${what}: install.sh says the account cannot forward" grep -q 'does not let alice forward' /tmp/said
  if [ "${5:-}" = hand ]; then
    check "${what}: the lines go into sshd_config itself" grep -q '^/etc/ssh/sshd_config, above its first Match line' /tmp/said
    check "${what}: and no line writes a file" test "$(grep -c 'sudo tee' /tmp/said)" = 0
    check "${what}: install.sh does not offer to do it" test -z "${fix}"
    check "${what}: the lines, put there, pass sshd -t and reload SSH" by_hand
  elif [ "${5:-}" = itself ]; then
    what="${what}, by install.sh itself"
    check "${what}: it is done" itself
  else
    check "${what}: the lines name alice's own file" grep -q '/etc/ssh/sshd_config.d/00-0-rootwell-alice.conf$' /tmp/said
    check "${what}: the lines pass sshd -t and reload SSH" paste
  fi
  check "${what}: SSH is reloaded" grep -qx 'systemctl reload ssh' /tmp/systemctl
  effective alice >/tmp/alice.after
  effective bob >/tmp/bob.after
  check "${what}: nothing changes for bob" cmp -s /tmp/bob.before /tmp/bob.after
  check "${what}: for alice, nothing changes but $3" only "$3" /tmp/alice.before /tmp/alice.after
  check "${what}: alice reaches Rootwell's port" reaches alice 127.0.0.1:4180
  if [ "$4" = yes ]; then
    check "${what}: alice still reaches what she reached before" reaches alice 127.0.0.1:2222
  else
    if reaches alice 127.0.0.1:2222; then wrong "${what}: alice reaches another address"; else ok "${what}: alice reaches no other address"; fi
  fi
  check "${what}: bob reaches Rootwell's port as before (${bob})" test "$(reach bob 127.0.0.1:4180)" = "${bob}"
  ask
  check "${what}: run again, install.sh says nothing" test ! -s /tmp/said
}

# --- As shipped: forwarding works, and install.sh says nothing ----------------
setup ''
ask
check 'as shipped, install.sh says nothing' test ! -s /tmp/said
check 'as shipped, alice reaches Rootwell'"'"'s port' reaches alice 127.0.0.1:4180

# --- Refused in each way a server can refuse it ------------------------------
case_of 'AllowTcpForwarding no' 'AllowTcpForwarding no\n' 'allowtcpforwarding permitopen' no
case_of 'DisableForwarding yes' 'DisableForwarding yes\n' \
  'allowagentforwarding allowstreamlocalforwarding allowtcpforwarding disableforwarding permitopen x11forwarding' no
check 'DisableForwarding yes: agent, X11 and socket forwarding stay off for alice' \
  grep -qx 'allowagentforwarding no' /tmp/alice.after
case_of 'AllowTcpForwarding remote' 'AllowTcpForwarding remote\n' 'allowtcpforwarding permitopen' no
check 'AllowTcpForwarding remote: remote forwarding stays for alice' grep -qx 'allowtcpforwarding yes' /tmp/alice.after
case_of 'PermitOpen elsewhere' 'PermitOpen 127.0.0.1:2222\n' 'permitopen' yes
check 'PermitOpen elsewhere: the address alice had stays' grep -qx 'permitopen 127.0.0.1:2222 127.0.0.1:4180' /tmp/alice.after
case_of 'a Match block for alice' 'Match User alice\n\tAllowTcpForwarding no\n' 'allowtcpforwarding permitopen' no
case_of 'a Match block for a group' 'AllowTcpForwarding no\nMatch Group hosts\n\tX11Forwarding no\n' 'allowtcpforwarding permitopen' no
case_of 'a Match block with quotes and a comment' 'AllowTcpForwarding no\nMatch Group "the hosts,host*" User="bob" # Address 192.0.2.7\n\tX11Forwarding no\n' \
  'allowtcpforwarding permitopen' no

# --- The same, by install.sh itself after a yes (ADR 0126) --------------------------
case_of 'AllowTcpForwarding no' 'AllowTcpForwarding no\n' 'allowtcpforwarding permitopen' no itself
case_of 'DisableForwarding yes' 'DisableForwarding yes\n' \
  'allowagentforwarding allowstreamlocalforwarding allowtcpforwarding disableforwarding permitopen x11forwarding' no itself
case_of 'AllowTcpForwarding remote' 'AllowTcpForwarding remote\n' 'allowtcpforwarding permitopen' no itself
case_of 'PermitOpen elsewhere' 'PermitOpen 127.0.0.1:2222\n' 'permitopen' yes itself
# A connection that is open stays open: she would lose the one she installs over.
setup 'AllowTcpForwarding no\n'
ask
mkfifo /tmp/typed
ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
  -i /root/.ssh/id -p 2222 alice@127.0.0.1 cat </tmp/typed >/tmp/heard &
open=$!
exec 9>/tmp/typed
echo before >&9
for _ in 1 2 3 4 5 6 7 8 9 10; do ! grep -qx before /tmp/heard || break; sleep 0.5; done
check 'a connection that is open: install.sh does it' itself
echo after >&9
exec 9>&-
wait "${open}" || true
check 'a connection that is open stays open' test "$(tr '\n' ' ' </tmp/heard)" = 'before after '
# What SSH would not take leaves nothing behind, and SSH answers as before.
for how in refused dies; do
  setup 'AllowTcpForwarding no\n'
  effective alice >/tmp/alice.before
  ask
  case "${how}" in refused) lines="${lines}\tNoSuchSetting yes\n" ;; dies) touch /tmp/ssh-dies ;; esac
  if itself; then wrong "a change ${how}: it counted as done"; else ok "a change ${how}: it does not count as done"; fi
  rm -f /tmp/ssh-dies /tmp/real
  check "a change ${how}: no file is left" test -z "$(find /etc/ssh/sshd_config.d -name '00-0-*')"
  effective alice >/tmp/alice.after
  check "a change ${how}: nothing changes for alice" cmp -s /tmp/alice.before /tmp/alice.after
  check "a change ${how}: SSH answers her" reaches_shell alice
done

# --- A Match block in a file read before the person's own ------------------------
# Their lines are in place and change nothing: install.sh says why, and does
# not give the same lines again.
setup 'AllowTcpForwarding no\n'
printf 'Match User alice\n\tAllowTcpForwarding no\n' >/etc/ssh/sshd_config.d/00-0-first.conf
ask
check 'a file read first: the lines are given once' paste
check 'a file read first: alice is refused still' test "$(reach alice 127.0.0.1:4180)" = no
ask
check 'a file read first: run again, install.sh says why' grep -q '^allows it: a Match block in a file that SSH reads before' /tmp/said
check 'a file read first: and gives no line to run' test "$(grep -c '^  ' /tmp/said)" = 0
check 'a file read first: and does not offer to do it' test -z "${fix}"

# --- SSH takes no files of /etc/ssh/sshd_config.d ----------------------------------
grep -vi '^[[:space:]]*include' /tmp/sshd_config.shipped >/tmp/sshd_config.alone
check 'the shipped configuration includes files' test "$(grep -ci '^include /etc/ssh/sshd_config.d/\*.conf' /tmp/sshd_config.shipped)" = 1
shipped=/tmp/sshd_config.alone
case_of 'no Include' 'AllowTcpForwarding no\n' 'allowtcpforwarding permitopen' no hand
case_of 'no Include, DisableForwarding yes' 'DisableForwarding yes\n' \
  'allowagentforwarding allowstreamlocalforwarding allowtcpforwarding disableforwarding permitopen x11forwarding' no hand
case_of 'no Include, a Match block for alice' 'Match User alice\n\tAllowTcpForwarding no\n' 'allowtcpforwarding permitopen' no hand
case_of 'an Include below a Match block' \
  'Match User alice\n\tAllowTcpForwarding no\nMatch all\n\tInclude /etc/ssh/sshd_config.d/*.conf\n' 'allowtcpforwarding permitopen' no hand
case_of 'an Include of another file' 'Include /etc/ssh/other.conf\nAllowTcpForwarding no\n' 'allowtcpforwarding permitopen' no hand
case_of 'an Include written another way' 'AllowTcpForwarding no\n include\tsshd_config.d/*.conf\n' 'allowtcpforwarding permitopen' no
mv /etc/ssh/sshd_config.d /tmp/sshd_config.d
shipped=/tmp/sshd_config.shipped
case_of 'no directory of files' 'AllowTcpForwarding no\n' 'allowtcpforwarding permitopen' no hand
mv /tmp/sshd_config.d /etc/ssh/sshd_config.d

# --- The service has another name --------------------------------------------------
check 'this system calls the service ssh' test "$(ssh_service)" = ssh
mkdir -p /tmp/units
touch /tmp/units/sshd.service
UNITS=/tmp/units
export UNITS
setup 'AllowTcpForwarding no\n'
ask
check 'where it is sshd, the line reloads sshd' grep -qx '  sudo sshd -t && sudo systemctl reload sshd' /tmp/said
unset UNITS

# --- SSH does not say --------------------------------------------------------------
# A configuration sshd does not read: it answers nothing, and install.sh says
# so, for an account it can name and for one it cannot.
printf 'NoSuchSetting yes\n' >>/etc/ssh/sshd_config
ask
check 'no answer: install.sh says so' grep -q 'did not say whether alice may forward' /tmp/said
check 'no answer: and where the lines are' grep -q 'docs/install.md has the lines' /tmp/said
check 'no answer: it gives no line to run' test "$(grep -c '^  ' /tmp/said)" = 0
account=''
forwarding >/tmp/said
check 'no answer, and no plain account name: it says so too' grep -q 'did not say whether your account may forward' /tmp/said
setup ''
forwarding >/tmp/said
check 'no plain account name, forwarding allowed: it says nothing' test ! -s /tmp/said

# --- A key's own limits, as docs/install.md has them -------------------------------
# sshd -T does not see them, so install.sh says nothing.
key_line() { # alice's key in authorized_keys, with the options $1 before it
  printf '%s%s\n' "${1:+$1 }" "$(cat /root/.ssh/id.pub)" >/home/alice/.ssh/authorized_keys
}
for limit in restrict no-port-forwarding 'permitopen="127.0.0.1:2222"'; do
  key_line "${limit}"
  ask
  check "a key with ${limit}: install.sh says nothing" test ! -s /tmp/said
  check "a key with ${limit}: SSH refuses Rootwell's port" test "$(reach alice 127.0.0.1:4180)" = no
done
allowed='restrict,pty,port-forwarding,permitopen="127.0.0.1:4180"'
key_line "${allowed}"
check "a key with ${allowed} reaches Rootwell's port" reaches alice 127.0.0.1:4180
check "a key with ${allowed} reaches no other address" test "$(reach alice 127.0.0.1:2222)" = no
key_line ''

# --- Asked as for this connection ----------------------------------------------
setup 'Match Address 192.0.2.0/24\n\tAllowTcpForwarding no\n'
SUDO_USER=alice SSH_CONNECTION='198.51.100.7 50000 198.51.100.10 22'
export SUDO_USER SSH_CONNECTION
account=$(person)
forwarding >/tmp/said
check 'a refusal for other addresses: install.sh says nothing' test ! -s /tmp/said
SSH_CONNECTION='192.0.2.7 50000 192.0.2.10 22'
forwarding >/tmp/said
check 'a refusal for this address: install.sh says it' grep -q 'does not let alice forward' /tmp/said

# --- SSH goes by where a connection comes from ----------------------------------
# The lines then hold for this connection alone. What sshd says of any other
# one, of the same account too, stays letter by letter (ADR 0125).
others() { # what sshd applies to every connection but this one
  effective alice 127.0.0.2
  effective alice 192.0.2.7
  effective alice 127.0.0.1 22
  effective alice 127.0.0.1 2222 192.0.2.10
  effective bob
  effective bob 127.0.0.2
}
place_case() { # place_case "what" "lines at the end of the configuration" "settings that may change for alice here" "hand", as case_of takes it
  what=$1
  setup "$2"
  effective alice >/tmp/alice.before
  others >/tmp/others.before
  check "${what}: alice is refused before" test "$(reach alice 127.0.0.1:4180)" = no
  ask
  check "${what}: the lines are for this connection alone" grep -q 'Match User alice Address 127.0.0.1 LocalAddress 127.0.0.1 LocalPort 2222' /tmp/said
  check "${what}: and install.sh says so" grep -q '^127.0.0.1 to 127.0.0.1, port 2222. Everything else stays as it is:$' /tmp/said
  if [ "${4:-}" = hand ]; then
    check "${what}: the lines, put into sshd_config, pass sshd -t and reload SSH" by_hand
  elif [ "${4:-}" = itself ]; then
    what="${what}, by install.sh itself"
    check "${what}: it is done" itself
  else
    check "${what}: the lines pass sshd -t and reload SSH" paste
  fi
  effective alice >/tmp/alice.after
  others >/tmp/others.after
  check "${what}: nothing changes for any other connection" cmp -s /tmp/others.before /tmp/others.after
  check "${what}: for alice here, nothing changes but $3" only "$3" /tmp/alice.before /tmp/alice.after
  check "${what}: alice reaches Rootwell's port from here" reaches alice 127.0.0.1:4180
  ask
  check "${what}: run again, install.sh says nothing" test ! -s /tmp/said
}
long=192.0.2.0/24
i=0
while [ "${i}" -lt 70 ]; do
  i=$((i + 1))
  long="${long},198.51.100.${i}/32"
done
for block in 'Address 192.0.2.0/24' 'User bob Address 192.0.2.0/24' 'host=*.example' 'LocalAddress 192.0.2.10' 'LocalPort 22' \
  'User "bob" Address "192.0.2.0/24"' 'Address 192.0.2.0/24 # the office'; do
  place_case "a block that goes by $(printf '%.40s' "${block}")" "AllowTcpForwarding no\nMatch ${block}\n\tAllowTcpForwarding yes\n" 'allowtcpforwarding permitopen'
done
# Each way a server can refuse, beside a rule about passwords for one place.
passwords='Match Address 10.0.0.0/8\n\tPasswordAuthentication yes\n'
place_case 'a rule about passwords, and DisableForwarding yes' "DisableForwarding yes\n${passwords}" \
  'allowagentforwarding allowstreamlocalforwarding allowtcpforwarding disableforwarding permitopen x11forwarding'
place_case 'a rule about passwords, and remote forwarding' "AllowTcpForwarding remote\n${passwords}" 'allowtcpforwarding permitopen'
check 'a rule about passwords: remote forwarding stays' grep -qx 'allowtcpforwarding yes' /tmp/alice.after
place_case 'a rule about passwords, and PermitOpen elsewhere' "PermitOpen 127.0.0.1:2222\n${passwords}" permitopen
check 'a rule about passwords: the address alice had stays' grep -qx 'permitopen 127.0.0.1:2222 127.0.0.1:4180' /tmp/alice.after
place_case 'a rule for a place' "AllowTcpForwarding no\nMatch Address 192.0.2.0/24\n\tAllowTcpForwarding yes\n" 'allowtcpforwarding permitopen' itself
shipped=/tmp/sshd_config.alone
place_case 'a rule for a place, and no Include' "AllowTcpForwarding no\nMatch Address 192.0.2.0/24\n\tAllowTcpForwarding yes\n" 'allowtcpforwarding permitopen' hand
shipped=/tmp/sshd_config.shipped

# Over real connections: 127.0.0.2 is the place with a rule, 127.0.0.1 any other.
from() { place=$1; reach alice "$2"; }
setup "AllowTcpForwarding no\nMatch Address 192.0.2.0/24,127.0.0.2\n\tAllowTcpForwarding local\n\tPermitOpen 127.0.0.1:2222\n"
check 'a rule for one place: what is reached there and elsewhere' test \
  "$(from 127.0.0.2 127.0.0.1:4180)$(from 127.0.0.2 127.0.0.1:2222)$(from 127.0.0.1 127.0.0.1:4180)" = noyesno
place=''
ask
check 'asked from elsewhere: the lines pass sshd -t and reload SSH' paste
check 'asked from elsewhere: Rootwell is reached there, and there alone' test "$(from 127.0.0.1 127.0.0.1:4180)$(from 127.0.0.2 127.0.0.1:4180)" = yesno
check 'asked from elsewhere: the place keeps what it had' test "$(from 127.0.0.2 127.0.0.1:2222)" = yes
SSH_CONNECTION='127.0.0.2 50000 127.0.0.1 2222'
forwarding >/tmp/said
check 'asked from the place: it gets lines and a file of its own' grep -q 'sudo tee /etc/ssh/sshd_config.d/00-0-rootwell-alice+127.0.0.2+127.0.0.1+2222.conf$' /tmp/said
check 'asked from the place: the lines pass sshd -t and reload SSH' paste
check 'asked from the place: Rootwell is reached, and what the rule allows' test "$(from 127.0.0.2 127.0.0.1:4180)$(from 127.0.0.2 127.0.0.1:2222)" = yesyes
check 'asked from the place: from elsewhere it is reached still, and no more' test "$(from 127.0.0.1 127.0.0.1:4180)$(from 127.0.0.1 127.0.0.1:2222)" = yesno
check 'and nothing of it is for bob' test "$(place=127.0.0.2; reach bob 127.0.0.1:4180)$(place=127.0.0.1; reach bob 127.0.0.1:4180)" = nono
place=''
SSH_CONNECTION='2001:db8::7 50000 2001:db8::10 22'
setup "AllowTcpForwarding no\n${passwords}"
forwarding >/tmp/said
check 'an IPv6 connection: the lines pass sshd -t' paste
/usr/sbin/sshd -T -C 'user=alice,host=2001:db8::7,addr=2001:db8::7,laddr=2001:db8::10,lport=22' >/tmp/alice.after
check 'an IPv6 connection: and hold for it' grep -qx 'permitopen 127.0.0.1:4180' /tmp/alice.after

# From one place to two addresses of the server: the lines for the second leave
# those for the first where they are.
setup "AllowTcpForwarding no\n${passwords}"
for to in 192.0.2.10 10.0.0.10; do
  SSH_CONNECTION="192.0.2.7 50000 ${to} 22"
  forwarding >/tmp/said
  check "to ${to}: the lines pass sshd -t" paste
done
for to in 192.0.2.10 10.0.0.10; do
  effective alice 192.0.2.7 22 "${to}" >/tmp/alice.after
  check "to both addresses: ${to} lets her reach Rootwell's port" grep -qx 'permitopen 127.0.0.1:4180' /tmp/alice.after
done

# Where what sshd says here may not be what it says of the connection, or what a
# block goes by is not known, there are no lines.
none_given() { # $1 what
  check "$1: install.sh says that SSH may go by the place" grep -q '^rules that may go by where a connection comes from, and what they say of$' /tmp/said
  check "$1: and gives no line to run" test "$(grep -c '^  ' /tmp/said)" = 0
}
for block in 'RDomain other' 'Address 192.0.2.0/24 RDomain="other"' '"Address" 192.0.2.0/24' 'User bob "Address" 192.0.2.0/24' "Address ${long}"; do
  setup "AllowTcpForwarding no\nMatch ${block}\n\tAllowTcpForwarding yes\n"
  ask
  none_given "a block that goes by $(printf '%.40s' "${block}")"
done
check 'the long line is one that sshd cuts' test "$(/usr/sbin/sshd -ddd -T -C user=alice,host=x,addr=127.0.0.1,laddr=127.0.0.1,lport=2222 2>&1 >/dev/null | grep "'Match Address 192" | grep -c "'.*'")" = 0
setup 'UseDNS yes\nAllowTcpForwarding no\nMatch Host *.example\n\tAllowTcpForwarding yes\n'
ask
none_given 'names looked up'
place_case 'names looked up, and no rule goes by one' "UseDNS yes\nAllowTcpForwarding no\n${passwords}" 'allowtcpforwarding permitopen'
setup 'AllowTcpForwarding no\nMatch Address 192.0.2.0/24\n\tAllowTcpForwarding yes\n'
(connection() { :; }; forwarding >/tmp/said)
none_given 'no connection to ask of'
# An sshd that names its blocks in other words: which there are is not known.
(
  sshd() { case "$1" in -ddd) /usr/sbin/sshd "$@" 2>&1 >/dev/null | sed 's/checking syntax for/reading/' >&2 ;; *) /usr/sbin/sshd "$@" ;; esac; }
  setup 'AllowTcpForwarding no\n'
  ask
)
none_given 'an sshd of other words'

kill "$(cat /run/sshd.pid)" "$(cat /run/rootwell-port.pid)" 2>/dev/null || true
[ "${failed}" = 0 ] || exit 1
echo "${system}: all cases pass"
