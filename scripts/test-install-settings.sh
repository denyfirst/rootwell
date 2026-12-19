#!/bin/sh
# Holds install.sh's reading of an installation's .env against Docker
# Compose itself, with install.sh's own functions and the release's compose
# file: whatever form a line takes, install.sh either refuses the file or
# reads the directory Compose mounts. Where they differed, an upgrade missed
# the vault and went on without a copy of it (re-review of 18 December 2026,
# RE-B4; ADR 0109). It starts no container and changes nothing outside its
# own temporary folder.
#
#   sh scripts/test-install-settings.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
docker compose version >/dev/null || {
	echo 'this test needs docker compose' >&2
	exit 1
}
etc=$(mktemp -d)
definitions=$(mktemp)
trap 'rm -rf -- "${etc}" "${definitions}"' EXIT
cp "${here}/../deploy/docker-compose.yml" "${etc}/docker-compose.yml"

awk '/^(settings_problem|mounted)\(\) \{$/ { inside = 1 }
	inside || /^setting\(\) \{ .* \}$/ { print }
	inside && /^}$/ { inside = 0 }' "${here}/install.sh" >"${definitions}"
for name in settings_problem setting mounted; do
	grep -q "^${name}() {" "${definitions}" || {
		echo "install.sh no longer defines ${name}" >&2
		exit 1
	}
done
# shellcheck disable=SC1090 # install.sh's own definitions, read above
. "${definitions}"
unset ROOTWELL_UID ROOTWELL_GID ROOTWELL_DATA_DIR ROOTWELL_KEY_DIR ROOTWELL_BACKUP_DIR
unset COMPOSE_FILE COMPOSE_PATH_SEPARATOR COMPOSE_ENV_FILES COMPOSE_DISABLE_ENV_FILE COMPOSE_PROJECT_NAME COMPOSE_PROFILES

failed=0
ok() { echo "ok    $1"; }
wrong() {
	echo "WRONG: $1"
	failed=1
}
resolved() { (cd "${etc}" && docker compose --profile maintenance config --format json 2>/dev/null); }
apart='ROOTWELL_UID=65532\nROOTWELL_GID=65532\nROOTWELL_KEY_DIR=/etc/rootwell/key\nROOTWELL_BACKUP_DIR=/srv/rootwell/backup\n'

# Each form: what install.sh must do with it, its name, and the lines for the
# data directory, as printf takes them.
forms=0
while IFS='|' read -r must what lines; do
	forms=$((forms + 1))
	# shellcheck disable=SC2059 # the lines are a format on purpose
	printf "${apart}${lines}\n" >"${etc}/.env"
	compose_reads=''
	if config=$(resolved); then compose_reads=$(mounted /data "${config}"); fi
	problem=$(settings_problem)
	if [ -n "${problem}" ]; then
		if [ "${must}" = refuse ]; then ok "${what}: refused (${problem})"; else wrong "${what}: refused (${problem})"; fi
	elif [ "${must}" = refuse ]; then
		wrong "${what}: taken as '$(setting ROOTWELL_DATA_DIR)', where Compose mounts '${compose_reads}'"
	elif [ "$(setting ROOTWELL_DATA_DIR)" = "${compose_reads}" ] && [ -n "${compose_reads}" ]; then
		ok "${what}: read as Compose reads it, ${compose_reads}"
	else
		wrong "${what}: read as '$(setting ROOTWELL_DATA_DIR)', where Compose mounts '${compose_reads}'"
	fi
done <<'EOF'
take|as install.sh writes it|ROOTWELL_DATA_DIR=/srv/rootwell/data
take|comment and empty lines around it|\n# the "vault"\n  # it's here\nROOTWELL_DATA_DIR=/srv/rootwell/data\n#ROOTWELL_DATA_DIR=/old\n
take|after going back|ROOTWELL_DATA_DIR=/srv/rootwell/data-v0.1.0-rc7
take|after a restore|ROOTWELL_DATA_DIR=/srv/rootwell/data-20261219T101112Z
take|another setting beside it|OTHER=a b $HOME # c\nROOTWELL_DATA_DIR=/srv/rootwell/data
take|dots, two slashes and one at the end|ROOTWELL_DATA_DIR=/srv/../srv/rootwell//data/
refuse|a comment after the value|ROOTWELL_DATA_DIR=/srv/rootwell/data # the vault
refuse|spaces after the value|ROOTWELL_DATA_DIR=/srv/rootwell/data\040\040
refuse|a tab after the value|ROOTWELL_DATA_DIR=/srv/rootwell/data\t
refuse|double quotes|ROOTWELL_DATA_DIR="/srv/rootwell/data"
refuse|single quotes|ROOTWELL_DATA_DIR='/srv/rootwell/data'
refuse|a Windows line end|ROOTWELL_DATA_DIR=/srv/rootwell/data\r
refuse|spaces before the name|ROOTWELL_DATA_DIR=/old\n  ROOTWELL_DATA_DIR=/srv/new
refuse|export before the name|ROOTWELL_DATA_DIR=/old\nexport ROOTWELL_DATA_DIR=/srv/new
refuse|a colon after the name|ROOTWELL_DATA_DIR=/old\nROOTWELL_DATA_DIR: /srv/new
refuse|a space after the name|ROOTWELL_DATA_DIR=/old\nROOTWELL_DATA_DIR =/srv/new
refuse|another setting in the value|TOP=/srv/new\nROOTWELL_DATA_DIR=${TOP}/data
refuse|a backslash in the value|ROOTWELL_DATA_DIR=/srv/a\\\\b
refuse|a hash in the value|ROOTWELL_DATA_DIR=/srv/da#ta
refuse|the name alone|ROOTWELL_DATA_DIR=/old\nROOTWELL_DATA_DIR
refuse|named twice|ROOTWELL_DATA_DIR=/old\nROOTWELL_DATA_DIR=/srv/new
refuse|inside another setting, in quotes|ROOTWELL_DATA_DIR=/srv/new\nX="\nROOTWELL_DATA_DIR=/old\n"
refuse|only inside another setting, in quotes|X="\nROOTWELL_DATA_DIR=/old\nY=1"
refuse|a byte order mark before the name|\357\273\277ROOTWELL_DATA_DIR=/srv/new
refuse|not named|OTHER=1
refuse|empty|ROOTWELL_DATA_DIR=
refuse|not a whole path|ROOTWELL_DATA_DIR=srv/rootwell/data
refuse|another compose file|ROOTWELL_DATA_DIR=/srv/new\nCOMPOSE_FILE=other.yml
EOF
[ "${forms}" = 28 ] || wrong "only ${forms} forms were tried"

# What an override makes of the mounts, by Compose's own account.
# shellcheck disable=SC2059 # as above
printf "${apart}ROOTWELL_DATA_DIR=/srv/rootwell/data\n" >"${etc}/.env"
override() { # with override $2 (as printf takes it), directory $3 is mounted from $4
	# shellcheck disable=SC2059 # as above
	printf "$2" >"${etc}/docker-compose.override.yml"
	if config=$(resolved) && [ "$(mounted "$3" "${config}")" = "$4" ]; then ok "$1: $3 is mounted from '$(echo "$4" | tr '\n' ' ' | sed 's/ $//')'"; else
		wrong "$1: $3 is seen as mounted from '$(mounted "$3" "${config}")'"
	fi
}
listen='services:\n  rootwell:\n    command: ["serve", "/data", "/key/instance.key", "/assets", "--listen", "192.168.1.5"]\n'
override 'an address to listen on' "${listen}" /data /srv/rootwell/data
override 'an address to listen on' "${listen}" /key /etc/rootwell/key
override 'an address to listen on' "${listen}" /backup /srv/rootwell/backup
both=$(printf '/mnt/other\n/srv/rootwell/data')
override 'another vault for the service' 'services:\n  rootwell:\n    volumes:\n      - type: bind\n        source: /mnt/other\n        target: /data\n' /data "${both}"
override 'another vault, written short' 'services:\n  rootwell:\n    volumes:\n      - /mnt/other:/data\n' /data "${both}"
override 'a named volume for the vault' 'services:\n  rootwell:\n    volumes:\n      - vault:/data\nvolumes:\n  vault:\n' /data "$(printf '/srv/rootwell/data\nvault')"

[ "${failed}" = 0 ] || {
	echo 'install.sh reads an installation otherwise than Docker Compose does' >&2
	exit 1
}
echo "install.sh reads .env as Docker Compose $(docker compose version --short) does, or refuses it."
