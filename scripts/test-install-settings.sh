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
resolved() { (cd "${etc}" && docker compose --profile maintenance config --format json "$1" 2>/dev/null); }
apart='ROOTWELL_UID=65532\nROOTWELL_GID=65532\nROOTWELL_KEY_DIR=/etc/rootwell/key\nROOTWELL_BACKUP_DIR=/srv/rootwell/backup\n'

# Each form: what install.sh must do with it, its name, and the lines for the
# data directory, as printf takes them.
forms=0
while IFS='|' read -r must what lines; do
	forms=$((forms + 1))
	# shellcheck disable=SC2059 # the lines are a format on purpose
	printf "${apart}${lines}\n" >"${etc}/.env"
	compose_reads=''
	if config=$(resolved rootwell); then compose_reads=$(mounted "${config}" | sed -n 's|^/data ||p'); fi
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
take|names that begin with a dot|ROOTWELL_DATA_DIR=/srv/.rootwell/..data/...
refuse|a slash at the end|ROOTWELL_DATA_DIR=/srv/rootwell/data/
refuse|two slashes|ROOTWELL_DATA_DIR=/srv//rootwell/data
refuse|a dot at the end|ROOTWELL_DATA_DIR=/srv/rootwell/data/.
refuse|a dot on the way|ROOTWELL_DATA_DIR=/srv/./rootwell/data
refuse|two dots at the end|ROOTWELL_DATA_DIR=/srv/rootwell/data/x/..
refuse|two dots on the way|ROOTWELL_DATA_DIR=/srv/../srv/rootwell/data
refuse|the top of everything|ROOTWELL_DATA_DIR=/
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
[ "${forms}" = 35 ] || wrong "only ${forms} forms were tried"

# What an override makes of each service's mounts and image, by Compose's own
# account.
# shellcheck disable=SC2059 # as above
printf "${apart}ROOTWELL_DATA_DIR=/srv/rootwell/data\n" >"${etc}/.env"
own='/data /srv/rootwell/data\n/key /etc/rootwell/key\n'
service_own="${own}/delivery /srv/rootwell/delivery\n" # the way to the server's own programs (ADR 0136)
template=$(sed -n 's/^    image: //p' "${etc}/docker-compose.yml" | sort -u)
override() { # with override $2 (as printf takes it), service $3 mounts the lines $4 (also so), and starts the release's image unless $5 says otherwise
	# shellcheck disable=SC2059 # as above
	printf "$2" >"${etc}/docker-compose.override.yml"
	# shellcheck disable=SC2059 # as above
	if config=$(resolved "$3") && [ "$(mounted "${config}")" = "$(printf "$4${5:-image ${template}\\n}" | LC_ALL=C sort)" ]; then ok "$1: seen in $3"; else
		wrong "$1: $3 is seen to mount '$(mounted "${config}" | tr '\n' ',')'"
	fi
}
listen='services:\n  rootwell:\n    command: ["serve", "/data", "/key/instance.key", "/assets", "--listen", "192.168.1.5"]\n'
override 'an address to listen on' "${listen}" rootwell "${service_own}"
override 'an address to listen on' "${listen}" maintenance "${own}/backup /srv/rootwell/backup\n"
service='services:\n  rootwell:\n'
# Compose keeps one source for a place, the override's.
override 'another vault for the service' "${service}    volumes:\n      - type: bind\n        source: /mnt/other\n        target: /data\n" rootwell '/data /mnt/other\n/delivery /srv/rootwell/delivery\n/key /etc/rootwell/key\n'
override 'another vault, written short' "${service}    volumes:\n      - /mnt/other:/data\n" rootwell '/data /mnt/other\n/delivery /srv/rootwell/delivery\n/key /etc/rootwell/key\n'
override 'and not for the maintenance commands' "${service}    volumes:\n      - /mnt/other:/data\n" maintenance "${own}/backup /srv/rootwell/backup\n"
override 'another way to the programs of the server' "${service}    volumes:\n      - /mnt/other:/delivery\n" rootwell "${own}/delivery /mnt/other\n"
override 'a named volume for the vault' "${service}    volumes:\n      - vault:/data\nvolumes:\n  vault:\n" rootwell '/data vault\n/delivery /srv/rootwell/delivery\n/key /etc/rootwell/key\n'
override 'a file over the vault' "${service}    volumes:\n      - /mnt/other.db:/data/rootwell.db\n" rootwell "${service_own}/data/rootwell.db /mnt/other.db\n"
override 'a place without a source' "${service}    volumes:\n      - /data/inner\n" rootwell "${service_own}/data/inner \n"
override 'memory over the vault, written long' "${service}    volumes:\n      - type: tmpfs\n        target: /data/inner\n" rootwell "${service_own}/data/inner \n"
override 'memory over the vault, written short' "${service}    tmpfs: /data/inner\n" rootwell "${service_own}tmpfs \"/data/inner\"\n"
override 'a secret over the vault' "${service}    secrets:\n      - source: other\n        target: /data/rootwell.db\nsecrets:\n  other:\n    file: /mnt/other.db\n" rootwell "${service_own}/data/rootwell.db other\n"
override 'a setting file put somewhere' "${service}    configs:\n      - other\nconfigs:\n  other:\n    file: /mnt/other\n" rootwell "${service_own}somewhere other\n"
override 'the way to Docker itself' "${service}    use_api_socket: true\n" rootwell "${service_own}use_api_socket\n"
override "another container's places" "${service}    volumes_from:\n      - container:other\n" rootwell "${service_own}volumes_from \"container:other\"\n"
override 'another image' "${service}    image: example.org/other:1\n" rootwell "${service_own}" 'image example.org/other:1\n'
override 'and not for the maintenance commands' "${service}    image: example.org/other:1\n" maintenance "${own}/backup /srv/rootwell/backup\n"
override 'an image built here' "${service}    build: .\n" rootwell "${service_own}" "build\nimage ${template}\n"
override 'another service beside it' 'services:\n  other:\n    image: example.org/other:1\n    volumes:\n      - /mnt/other:/data\n' rootwell "${service_own}"

# Going back restores into a directory .env does not name yet: the one in
# the environment counts, with the kept compose file and the override given.
cp "${etc}/docker-compose.yml" "${etc}/docker-compose-v1.0.0.yml"
printf 'services:\n  maintenance:\n    user: "1:1"\n' >"${etc}/docker-compose.override.yml"
config=$(cd "${etc}" && ROOTWELL_DATA_DIR=/srv/rootwell/data-v1.0.0 docker compose -f docker-compose-v1.0.0.yml -f docker-compose.override.yml --profile maintenance config --format json maintenance)
if [ "$(mounted "${config}")" = "$(printf '/backup /srv/rootwell/backup\n/data /srv/rootwell/data-v1.0.0\n/key /etc/rootwell/key\nimage %s' "${template}")" ] && printf '%s\n' "${config}" | grep -q '"user": "1:1"'; then
	ok 'going back restores into the new directory, with the override'
else
	wrong 'going back would restore elsewhere, or without the override'
fi

[ "${failed}" = 0 ] || {
	echo 'install.sh reads an installation otherwise than Docker Compose does' >&2
	exit 1
}
echo "install.sh reads .env as Docker Compose $(docker compose version --short) does, or refuses it."
