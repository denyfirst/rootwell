# Rootwell with Docker on Linux: private volumes and recovery

**Status:** development design.

- `compose.yaml` is for local use and testing on a Linux host.
- A release starts the same container from its own `docker-compose.yml`,
  which names the image by digest (ADR 0094, [`verify.md`](verify.md)).
  Installing it is in [`install.md`](install.md). On such a server, run the
  commands below with `sudo`, in `/etc/rootwell`. `docker compose build`
  is not needed there; the image comes from the release.
- On such a server, Docker Compose reads the three directories from
  `/etc/rootwell/.env`, but the shell does not, and `sudo` does not pass an
  `export` on to Docker. So where a step below uses `$ROOTWELL_…` in the
  shell, or moves Rootwell to another directory, it shows the server's lines
  too: they read `.env`, and change it only once the step has worked.

The daemon answers over HTTPS on port 4180 of the host's loopback addresses,
`127.0.0.1` and `[::1]`, and on a LAN address only when you add one
([below](#reach-rootwell-from-another-machine)). `network_mode: host` lets it
do so, at the cost of the container's network isolation. Do not expose
Rootwell to the internet.

The image takes the public CA bundle from its pinned base image. It installs
no staging or test roots in the system trust. Maintenance containers have no
network.

## First setup

On a Linux host you control, choose **three different** absolute directories:
one for data, one for the instance key and one for backups. None may be inside
another. A backup directory on the same disk as the data, as `install.sh`
makes it, guards against a bad change, not against losing the disk: keep
backups you rely on off this host too.

```sh
export ROOTWELL_UID="$(id -u)" ROOTWELL_GID="$(id -g)"
export ROOTWELL_DATA_DIR=/srv/rootwell-private/data
export ROOTWELL_KEY_DIR=/srv/rootwell-key/private
export ROOTWELL_BACKUP_DIR=/srv/rootwell-backup/private
install -d -m 0700 "$ROOTWELL_DATA_DIR" "$ROOTWELL_KEY_DIR" "$ROOTWELL_BACKUP_DIR"
docker compose build rootwell
docker compose run --rm maintenance init /data /key/instance.key
```

1. The terminal shows, once, the instance key's recovery code (`RW1-` and
   groups of letters and digits). Type `SAVED` once it is kept. Then it
   prints a setup link for the first account, which works once, for 24 hours.
2. Keep the recovery code offline, apart from this host and from the backups.
   It is the key file's only backup. Losing both the key file and the code
   loses every saved certificate and key.
3. Start the service with `docker compose up -d rootwell`. The image runs
   `serve /data /key/instance.key /assets`; the service mounts `/key`
   read-only, and `/srv/rootwell/delivery`, in which it reaches the program that puts
   certificates in their place on this server. Here that folder stays empty. The first
   start makes Rootwell's own certificate authority, and `docker compose logs rootwell`
   shows the authority's SHA-256 fingerprint.
4. Trust that authority in your browser, checking the fingerprint, as in
   [`RECOVERY.md`](RECOVERY.md#without-ssh-to-the-server).
5. Open the setup link on the same host; it fills in the code. Choose a name
   and a password of at least 15 characters. Add Rootwell to an
   authenticator app on your phone and enter the code it shows, then save the
   ten recovery codes, which are shown only once.

The maintenance service uses `logging.driver: none`, so the codes it prints
never reach Docker's logs; a TTY alone would not prevent that. If you run the
image outside Compose, pass `--log-driver none` yourself.

If the setup link runs out before it is used, make a new one:

```sh
docker compose stop rootwell
docker compose run --rm maintenance setup-code /data /key/instance.key
docker compose up -d rootwell
```

## Reach Rootwell from another machine

By default Rootwell answers only on the host itself. To reach it over the LAN
or a VPN, add the host's address, and any DNS name that leads to it, to
Rootwell's names. `192.168.1.5` is an example:

```sh
docker compose stop rootwell
docker compose run --rm -T maintenance serving-names /data /key/instance.key 192.168.1.5
```

Then tell the service to listen on that address, with a
`compose.override.yaml` next to `compose.yaml`; Compose reads it by itself:

```yaml
services:
  rootwell:
    command: ["serve", "/data", "/key/instance.key", "/assets", "--listen", "192.168.1.5"]
```

```sh
docker compose up -d rootwell
```

- Every change of names makes a **new certificate authority**, and
  `serving-names` prints its fingerprint. On every computer, remove the old
  one first, then trust the new one: both have the same name.
- On a server set up by `install.sh`, the
  [line that ends the browser's warning](RECOVERY.md#with-ssh-to-the-server)
  takes the authority from a file, which still holds the old one. This line,
  after `serving-names` and with the service still stopped, puts the new one
  there:

  ```sh
  cd /etc/rootwell && sudo docker compose run --rm -T maintenance authority /data /key/instance.key | sudo tee rootwell-ca.pem >/dev/null
  ```

- If the host has a firewall, let your own network reach port 4180, and nobody
  else.
- Rootwell listens only on an address the names cover. It starts without any
  other, and `docker compose logs rootwell` says so.
- With [a certificate of your own](RECOVERY.md#with-a-certificate-of-your-own),
  chosen on the Installation page, leave `serving-names` out: the override file
  and `docker compose up -d rootwell` are enough.
- Then open `https://192.168.1.5:4180` from the other machine.
- `serving-names` with no names goes back to the host only; remove the
  override file too. The rules for names are in
  [`RECOVERY.md`](RECOVERY.md#reach-rootwell-from-another-machine).

## Lost phone, passkey or password

Passkeys, added on the Account page, stand in for the phone code; how they
work, and why they need a DNS name rather than an IP address, is in
[`RECOVERY.md`](RECOVERY.md#passkeys).

- **Lost phone:** sign in with one of the recovery codes in place of the
  phone code. Then, on the Account page, move to a new phone, or make new
  recovery codes if few are left. Either one signs out every other browser.
- **Lost passkey device:** sign in with the phone code, or a recovery code,
  and remove its passkey on the Account page. That signs out every other
  browser.
- **Lost password, or lost phone and recovery codes:** make a setup link for
  the account, with its name (`ada` here), and open it to choose a new
  password:

  ```sh
  docker compose stop rootwell
  docker compose run --rm maintenance setup-code /data /key/instance.key ada
  docker compose up -d rootwell
  ```

  It replaces the password, the phone and the recovery codes, removes every
  passkey, since the device that holds one may be lost too, and leaves the
  certificates alone. The code works once, for 24 hours, and only for that
  name.

## Backup

On the **Installation** page, in the menu under Account, choose **Download a
backup**. Rootwell asks for a code from the phone, a recovery code or a
passkey, unless you entered one in the last ten minutes, and the browser
saves `rootwell-backup-<date and time>.db`. The service keeps running.

- The backup is a consistent copy of the whole vault: every certificate and
  key, the account, its passkeys and Rootwell's certificate authority, all
  sealed. It holds no instance key, so it opens only with the key Rootwell
  had when it was made, or that key's recovery code.
- Keep it off-site, apart from the recovery code. To restore it, copy it into
  `ROOTWELL_BACKUP_DIR`, readable by the same UID.
- Without the key, a backup still shows how many records of each kind it
  holds, which certificates have a saved key, and roughly how large each
  record is; never their content. Keep it as private as the vault.
- Rootwell makes no automatic backups. Make a new one after changes you want
  to keep, and rehearse a restore from time to time.
- A backup keeps what the vault held when it was made: a key deleted in
  Rootwell later is still in it. Rootwell's own file no longer holds the key
  once the delete is done. Only when the disk had no room to write the file
  anew does the key, still sealed, stay in it until the next change, stop or
  start that can.

The page hands out up to 64 MiB. A larger vault is copied on the host with
the service stopped:

```sh
docker compose stop rootwell
cp -a "$ROOTWELL_DATA_DIR/rootwell.db" "$ROOTWELL_BACKUP_DIR/rootwell-backup-2026-11-24.db"
docker compose up -d rootwell
```

On a server set up by `install.sh`:

```sh
cd /etc/rootwell
DATA=$(sed -n 's/^ROOTWELL_DATA_DIR=//p' .env) BACKUP=$(sed -n 's/^ROOTWELL_BACKUP_DIR=//p' .env)
sudo docker compose stop rootwell && sudo cp -a "$DATA/rootwell.db" "$BACKUP/rootwell-backup-$(date -u +%Y%m%dT%H%M%SZ).db"; sudo docker compose up -d rootwell
```

**Never copy `ROOTWELL_KEY_DIR` to the backup location.** The recovery code
is the key's backup.

## Restore on a clean volume

`restore` writes a backup only into an empty data directory, so point
`ROOTWELL_DATA_DIR` at a new one owned by the same UID, and keep the old one
until the restored Rootwell works. The backup must be in
`ROOTWELL_BACKUP_DIR`, which the container sees as `/backup`; its name below
is an example:

```sh
docker compose stop rootwell
export ROOTWELL_DATA_DIR=/srv/rootwell-private/restored
install -d -m 0700 "$ROOTWELL_DATA_DIR"
docker compose run --rm maintenance restore /backup/rootwell-backup-20261124T120000Z.db /data /key/instance.key
docker compose up -d rootwell
```

On a server set up by `install.sh`, put the backup in your home directory
and run these lines. They take the newest `rootwell-backup-…` file there and
say which, copy it into the backup directory, restore it into a new data
directory under `/srv/rootwell`, and only then name that directory in `.env`:

```sh
cd /etc/rootwell
NAME=$(cd && ls rootwell-backup-*.db | tail -n 1) NEW=/srv/rootwell/data-$(date -u +%Y%m%dT%H%M%SZ); echo "Restoring $NAME"
sudo install -m 0600 -o 65532 -g 65532 "$HOME/$NAME" "$(sed -n 's/^ROOTWELL_BACKUP_DIR=//p' .env)/$NAME"
sudo docker compose stop rootwell && sudo install -d -m 0700 -o 65532 -g 65532 "$NEW" && sudo env ROOTWELL_DATA_DIR="$NEW" docker compose run --rm maintenance restore "/backup/$NAME" /data /key/instance.key && sudo sed -i "s|^ROOTWELL_DATA_DIR=.*|ROOTWELL_DATA_DIR=$NEW|" .env
sudo docker compose run --rm -T maintenance authority /data /key/instance.key | sudo tee rootwell-ca.pem >/dev/null
sudo docker compose up -d rootwell
```

If `restore` refuses, `.env` still names the old directory, and the last line
starts Rootwell on it again. The old data directory stays either way; remove it
once the restored Rootwell works. The line before the last puts the authority of
the vault that Rootwell then runs on where the
[line that ends the browser's warning](RECOVERY.md#with-ssh-to-the-server) takes
it from.

- The maintenance container sees `/backup` read-only: `restore` only reads
  the backup, and nothing run there can change or remove one.
- `restore` keeps the backup only if it opens with `/key/instance.key` and
  every record in it opens too; otherwise it leaves `/data` empty. It says
  when a backup is damaged: restore another one. A backup opens only with the
  key the vault had when it was made: after a key rotation, an older backup
  needs the old key, or its old recovery code.
- If Rootwell does not start and `docker compose logs rootwell` says that
  `rootwell.db` is damaged, the key is not the reason. Keep the data
  directory, check the disk, and restore the newest backup as above.
- **If the key file is lost too,** point `ROOTWELL_KEY_DIR` at an empty `0700`
  directory owned by the same UID first; on a server set up by `install.sh`,
  use the lines of [Move to another server](#move-to-another-server). `restore`
  then asks for the instance key's recovery code, and writes the key file from it
  once the backup opens with it.
- A copy made on the host restores the same way.
- **If Rootwell renewed certificates by itself, that waits.** The server the backup is
  from may still run, and two of them would renew the same certificates. `restore`
  says so. Once the other one is stopped, press **Go on with renewals** on the Renewals
  page. Until then Rootwell asks for no certificate and puts none anywhere, and the
  alerts at 30, 14 and 7 days count for every one.

The account comes back as it was when the backup was made: sign in again,
with the password and phone of that time, and check that the certificates
are there. If those are lost, make a setup code with the account's name, as
above. The certificate authority and its names come back as they were too,
and so do the account's passkeys: on the Account page, remove again any you
removed since the backup. Recovery codes used since the backup work again,
and so does the phone of that time: on the Account page, **Make new codes**,
and **Move to a new phone** if you changed phones since.

## Move to another server

For a server that is gone, or that you want to leave. You need a backup and the
recovery code of the key it was made with; everything else is in the backup. If
the old server or its disk may be in other hands, go on afterwards with
[If a copy may have been taken](RECOVERY.md#if-a-copy-may-have-been-taken). If
the old server still runs, make the backup, then stop Rootwell there
(`cd /etc/rootwell && sudo docker compose down`): two of them would both send
alerts, and what you change in one is missing in the other.

1. Install Rootwell on the new server, as in [`install.md`](install.md). Its
   recovery code opens only the empty vault it makes there, which the lines
   below put aside. **Keep the old server's code.** Make no account: yours comes
   with the backup.
2. Put the backup in your home directory on the new server.
3. Run these lines there. They restore the newest `rootwell-backup-…` file into
   a new data directory and a new key directory, and only then name both in
   `.env`. **Type the old server's recovery code** when they ask for one:

   ```sh
   cd /etc/rootwell
   NAME=$(cd && ls rootwell-backup-*.db | tail -n 1) NOW=$(date -u +%Y%m%dT%H%M%SZ); echo "Restoring $NAME"
   NEW=/srv/rootwell/data-$NOW NEWKEY=/etc/rootwell/key-$NOW
   sudo install -m 0600 -o 65532 -g 65532 "$HOME/$NAME" "$(sed -n 's/^ROOTWELL_BACKUP_DIR=//p' .env)/$NAME"
   sudo docker compose stop rootwell && sudo install -d -m 0700 -o 65532 -g 65532 "$NEW" "$NEWKEY" && sudo env ROOTWELL_DATA_DIR="$NEW" ROOTWELL_KEY_DIR="$NEWKEY" docker compose run --rm maintenance restore "/backup/$NAME" /data /key/instance.key && sudo sed -i -e "s|^ROOTWELL_DATA_DIR=.*|ROOTWELL_DATA_DIR=$NEW|" -e "s|^ROOTWELL_KEY_DIR=.*|ROOTWELL_KEY_DIR=$NEWKEY|" .env
   sudo docker compose run --rm -T maintenance authority /data /key/instance.key | sudo tee rootwell-ca.pem >/dev/null
   sudo docker compose up -d rootwell
   ```

4. Connect to the new server as `install.sh` said there, and sign in with your
   name, password and phone, as on the old one. Computers that trusted the old
   server's authority trust the new one's: it is the same.
5. If Rootwell renewed certificates by itself, press **Go on with renewals** on the
   Renewals page, once the old server is stopped or nobody can reach it any more.
6. If it kept websites on the old server up to date, and they moved here too, run
   `sudo /usr/local/sbin/rootwell-deliver add` for each
   ([`install.md`](install.md#certificates-of-websites-on-this-server)). On the
   Renewals page, under **On this server**, stop the ones that have no place here, and
   put the others there again.

If `restore` refuses, `.env` still names the empty vault and its key, and the last
line starts Rootwell on them again: nothing is lost, and the lines can be run once
more. Once it works, cross out the recovery code that the new server showed. The empty
vault stays beside yours; when `install.sh` runs the next time, it names the line that
removes it.

If browsers reached the old server at an address on the LAN, give Rootwell the new
one ([Reach Rootwell from another machine](#reach-rootwell-from-another-machine)).

## Lost key file

If the key file is lost but the data directory is not, point
`ROOTWELL_KEY_DIR` at an empty `0700` directory owned by the same UID, and
rebuild the key file from the recovery code before starting the service. On a
server set up by `install.sh`, that is the key directory `.env` names,
`/etc/rootwell/key` unless you chose another; if it is gone too, make it again
in `/etc/rootwell` first:

```sh
sudo install -d -m 0700 -o 65532 -g 65532 "$(sed -n 's/^ROOTWELL_KEY_DIR=//p' .env)"
```

Then:

```sh
docker compose stop rootwell
docker compose run --rm maintenance key-restore /data /key/instance.key
docker compose up -d rootwell
```

- It asks for the code on the terminal and checks that the code opens the
  vault in `/data` before writing anything. A code from another installation
  is refused.
- It refuses while the service runs, because the service holds the vault.
- It never replaces an existing key file.

## Move to a new instance key

Move to a new instance key when the key file or its recovery code may have
been seen or copied:

```sh
docker compose stop rootwell
docker compose run --rm maintenance key-rotate /data /key/instance.key
docker compose up -d rootwell
```

- It shows the new key's recovery code once. Type `SAVED` once it is kept;
  until then nothing changes. It then moves the vault to the new key in one
  step, rewrites its file so nothing left in it opens with the old key, and
  puts the new key file in place of the old one. Everything in the vault
  stays as it was.
- **Backups made before keep opening with the old key and its old recovery
  code only.** Keep the old code as long as you keep those backups, and make
  a new backup after rotating. On a server set up by `install.sh`, the copy
  from before the last upgrade, `rootwell-before-<release>.db` in the backup
  directory, is one of them: remove it once the release runs well.
- If a copy of the vault may be in other hands with the old key or its code,
  rotating is the first step only: [`RECOVERY.md`](RECOVERY.md#if-a-copy-may-have-been-taken)
  lists what else to replace. Here `serving-names` runs as in
  [Reach Rootwell from another machine](#reach-rootwell-from-another-machine).
- If it is interrupted, the next `key-rotate` finds `instance.key.new` beside
  the key file, refuses and says what to do, as in
  [`RECOVERY.md`](RECOVERY.md#move-to-a-new-instance-key).

## Show the recovery code again

`key-export` prints the recovery code of the key in `/key/instance.key`, once
it has checked that the key opens the vault:

```sh
docker compose stop rootwell
docker compose run --rm maintenance key-export /data /key/instance.key
docker compose up -d rootwell
```

## What CI proves

`scripts/test-container-volume.sh` runs only in CI's disposable
`RUNNER_TEMP`. It creates four bind mounts (data, key, backup and a scratch
directory for the test) and checks:

- a volume seeded by the base commit (or by the candidate, when the base
  predates the vault) reopens in a new container with the candidate: the saved
  certificate and its key come back, a change is accepted, and another key is
  refused;
- the service starts on it and mounts only `/data`, `/key` and `/delivery`;
- it serves `/rootwell-ca.pem`, and its sign-in page verifies against that
  authority over TLS 1.3, after the first start and after a restart;
- a second opener is refused while the service holds the vault;
- a data directory others can read is refused;
- the service restarts on the same volume;
- maintenance output never reaches `docker logs`;
- when the seed writes a setup code, the server's log never holds it.

The drill does not restore a backup yet. `rootwelld restore` has its own
tests, and a backup from the Installation page was restored through the
maintenance container on a test machine by hand (`STATUS.md`). This does not
cover every storage fault, a compromised host or off-site durability.
