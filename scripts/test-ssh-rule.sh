#!/bin/sh
# Checks the SSH lines install.sh prints against OpenSSH itself, in throwaway
# containers of the systems install.sh installs Docker on: install.sh asks
# sshd what the person's account may forward, and the lines it prints, run as
# a person pastes them, pass sshd -t, let that account reach Rootwell's port
# over a real SSH connection, change nothing else for it, and nothing at all
# for any other account (review of 16 December 2026, E-F6; ADR 0105).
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
# root runs them as they are, and the daemon is started again instead.
printf '#!/bin/sh\nexec "$@"\n' >/usr/local/bin/sudo
printf '#!/bin/sh\necho "systemctl $*" >>/tmp/systemctl\n' >/usr/local/bin/systemctl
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
/usr/sbin/sshd -o ListenAddress=127.0.0.1 -p 4180 -o PidFile=/run/rootwell-port.pid

# install.sh's own functions, as it defines them.
eval "$(awk '/^(connection|person|forwarding)\(\) \{$/ { p = 1 } p { print } p && /^}$/ { p = 0 }' /scripts/install.sh)"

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
  /usr/sbin/sshd -p 2222
}
setup() { # the shipped configuration, then the lines $1 at its end
  cp /tmp/sshd_config.shipped /etc/ssh/sshd_config
  printf '%b' "$1" >>/etc/ssh/sshd_config
  rm -f /etc/ssh/sshd_config.d/00-0-rootwell-*.conf /tmp/systemctl
  serve
}
effective() { # what sshd applies to account $1 connecting as these cases do
  /usr/sbin/sshd -T -C "user=$1,host=127.0.0.1,addr=127.0.0.1,laddr=127.0.0.1,lport=2222" | sort
}
reaches() { # account $1 opens a channel to $2 through the server's SSH
  timeout 5 ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -i /root/.ssh/id -p 2222 "$1@127.0.0.1" -W "$2" </dev/null 2>/dev/null | head -c 8 | grep -q '^SSH-2.0'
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
only() { # only settings among $1 differ between effective files $2 and $3
  for key in $(diff "$2" "$3" | sed -n 's/^[<>] \([a-z0-9]*\) .*/\1/p' | sort -u); do
    case " $1 " in *" ${key} "*) ;; *) echo "  ${key} changed too" >&2; return 1 ;; esac
  done
}

# case "what" "lines at the end of the shipped configuration" "settings
# that may change for alice" "whether alice keeps another address"
case_of() {
  what=$1
  setup "$2"
  effective alice >/tmp/alice.before
  effective bob >/tmp/bob.before
  bob=$(reach bob 127.0.0.1:4180)
  check "${what}: alice is refused before" test "$(reach alice 127.0.0.1:4180)" = no
  ask
  check "${what}: install.sh says the account cannot forward" grep -q 'does not let alice forward' /tmp/said
  check "${what}: the lines name alice's own file" grep -q '/etc/ssh/sshd_config.d/00-0-rootwell-alice.conf$' /tmp/said
  check "${what}: the lines pass sshd -t and reload SSH" paste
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

# --- Asked as for this connection ----------------------------------------------
setup 'Match Address 192.0.2.0/24\n\tAllowTcpForwarding no\n'
SUDO_USER=alice SSH_CONNECTION='198.51.100.7 50000 198.51.100.10 22'
export SUDO_USER SSH_CONNECTION
account=$(person)
forwarding >/tmp/said
check 'a refusal for other addresses: install.sh says nothing' test ! -s /tmp/said
SSH_CONNECTION='192.0.2.7 50000 192.0.2.10 22'
forwarding >/tmp/said
check 'a refusal for this address: install.sh gives the lines' grep -q 'does not let alice forward' /tmp/said

kill "$(cat /run/sshd.pid)" "$(cat /run/rootwell-port.pid)" 2>/dev/null || true
[ "${failed}" = 0 ] || exit 1
echo "${system}: all cases pass"
