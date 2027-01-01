# Running Rootwell from a release

One block of lines downloads the release, checks its signature, and hands
the checked `install.sh` to root, which installs Docker if it is missing and
then Rootwell. The same lines with a newer version upgrade it. It is Mohur's
way, on Porch's release (ADR 0094). The first release is `v0.1.0`.

Rootwell holds private keys. Run it on a machine only you administer, and do
not expose it to the internet. No person has audited it
([what AI reviewers found](AUDIT-2026-12-16.md)): until a specialist has read
how it keeps keys, give it only certificates and keys you can replace.

## What the server needs

- Linux on x86-64 or arm64. On Ubuntu 24.04 or later and Debian 13 or later,
  `install.sh` installs Docker from the system's own packages. Anywhere else,
  install Docker 25 or later with `docker compose` first, as
  [Docker's guide](https://docs.docker.com/engine/install/) says.
- `curl` and `ssh-keygen`, which Ubuntu has.
- A user who may use `sudo`.

No Go, no source and no binaries: the image holds `rootwelld`, the pages it
serves and the public roots, with no shell, no package manager and no libc,
built byte for byte the same wherever it is built.

There are three steps, each in a place of its own:

1. [on the server](#1-on-the-server-install), paste one block of lines;
2. [on your own computer](#2-on-your-own-computer-connect), run one `ssh` line;
3. [in your browser](#3-in-your-browser-make-your-account), make your account.
   One more line before it ends the browser's warning.

`install.sh` ends with the second and the third, filled in for your server.

### Two codes, and which is which

| | Recovery code | Setup link |
| --- | --- | --- |
| Looks like | `RW1-` and groups of capital letters and digits | `https://localhost:4180/setup#code=…` |
| Comes | in the middle of the install, before `SAVED` | as the last line of the install |
| What it is for | rebuilding the key file, if this server ever loses it | making your account, once |
| What you do | write it down and keep it for as long as you use Rootwell | open it in your browser |
| How long it works | for as long as the vault keeps its key | once, for 24 hours; a new one can always be made |
| If it is lost | all is well while the key file is there: [show it again](CONTAINER-RECOVERY.md#show-the-recovery-code-again). Without both, every saved certificate and key is lost | nothing is lost |

The recovery code never goes into a web page, and nobody has to type it now.

## 1. On the server: install

Paste these lines. `V` is the newest release: the change made just before a
release writes its number here. For another release, write that one's number, as the
[releases page](https://github.com/denyfirst/rootwell/releases) shows it:

<!-- scripts/install-lines-test.sh runs these lines as they are here. -->
```sh
V=v0.1.0
cd && mkdir -p "rootwell-${V}" && cd "rootwell-${V}"
for f in install.sh docker-compose.yml SHA256SUMS SHA256SUMS.sig; do for try in 1 2 3; do curl -fsSLO "https://github.com/denyfirst/rootwell/releases/download/${V}/${f}" && break; sleep 2; done; done
echo 'releases@denyfirst.dev ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I releases@denyfirst.dev -n rootwell-release@denyfirst.dev -s SHA256SUMS.sig < SHA256SUMS && awk -v v="${V}" 'BEGIN { w["install.sh"]; w["docker-compose.yml"]; w["rootwell-image_" v ".tar"] } length($1) == 64 && $1 !~ /[^0-9a-f]/ && $0 == $1 "  " $2 { n[$2]++ } END { for (f in w) if (n[f] != 1) exit 1 }' SHA256SUMS && sha256sum --ignore-missing -c SHA256SUMS && test -f install.sh && test -f docker-compose.yml || { rm -f install.sh docker-compose.yml; echo 'STOP: the download did not verify and was removed'; }
rm -f allowed_signers SHA256SUMS SHA256SUMS.sig
sudo sh install.sh --version="${V}"
```

The check has to print `Good "rootwell-release@denyfirst.dev" signature for
releases@denyfirst.dev with ED25519 key
SHA256:ut6bginhZ4lZINMSXNDv3vJ6fyvmDHhtnoBJH0/Nr9Y`, then
`docker-compose.yml: OK` and `install.sh: OK`. Otherwise it prints `STOP` and
removes what it downloaded, so the last line has nothing to run. Paste all of
them each time, from the first: the later ones work in the folder that the second
makes. Each file is tried three times: a `curl:` error above a good check is a try
that was repeated. `STOP` below such errors means that a download kept
failing, or that `V` names no release, or one the releases page does not show
yet because it is still being made.

- The key is written out, not fetched: a key fetched from GitHub comes from
  the same place as the release, and whoever could replace one could replace
  the other.
- The release is named, not taken as GitHub's *latest*: a signature says who
  made a release, not that it is the newest. The `awk` part checks that the
  signed list names `install.sh`, the compose file and `V`'s image, each
  exactly once and compared as plain text: a list that does not name a file
  cannot vouch for it, and a version's dots are not read as "any character".
- The signature is checked for Rootwell releases alone
  (`rootwell-release@denyfirst.dev`). The same key signs other Denyfirst
  products, and none of their signatures passes here.
- The files are yours until root copies them, at the start of the last line.
  A program that runs under your account on the server could change them
  before that, as it could change what you type: use an account nothing else
  runs under.
- [`verify.md`](verify.md) says what each part proves.

`install.sh` checks everything before it changes anything. Then it:

1. installs Docker from the system's packages, if `docker compose` is
   missing;
2. fetches the image the compose file names by its digest, from `ghcr.io`,
   anonymously; Docker refuses any bytes that do not hash to that digest. The
   image itself says which release it is, and has to say `V`;
3. makes the vault's, the key's and the backups' directories,
   `/srv/rootwell/data`, `/etc/rootwell/key` and `/srv/rootwell/backup`,
   private to the user the container runs as, `65532`, and writes the
   compose file and its settings to `/etc/rootwell`. From `v0.2.0` on it also takes
   one small program out of the image, `/usr/local/sbin/rootwell-deliver`, and makes
   the folder `/srv/rootwell/delivery`. Both do nothing until you
   [use them](#certificates-of-websites-on-this-server);
4. makes the vault. The terminal shows, once, the instance key's
   **recovery code** (`RW1-` and groups of letters and digits). Write it
   down, keep it offline and away from this server, then type `SAVED`, in
   capitals or not; anything else is asked about again. It is
   the key file's only backup: losing both the key file and the code loses
   every saved certificate and key. Nothing of this reaches Docker's logs:
   the maintenance container has no log and no network;
5. starts Rootwell, which comes back by itself after a reboot, and prints
   how to open it, in numbered steps that say where each is done: the SSH line
   with this server's address and port, one line that ends the browser's
   warning, its authority's SHA-256 fingerprint and, last, a **setup link** for
   the first account, which works once, for 24 hours. Its code is after the `#`,
   which browsers never send, so it reaches no log either.

On a terminal with colours, what you have to keep is marked in yellow, what you
run or open in green, and the code inside the link in bold.

If you stop before `SAVED`, with Ctrl+C say, nothing is made, and the code you
saw opens nothing: cross it out. To start over, run the last line again, alone,
in the same folder; `install.sh` gives it. It shows a new code.

Run it in a terminal, as it is: `install.sh` refuses a first install whose
input or output is not the terminal, such as `| tee install.log` or
`> install.log` after it, so the recovery code and the setup link never land
in a file. It also refuses a key directory that leads into the data or the
backup directory, or holds them, through a link too: a copy of the data or of
the backups must never carry the key that opens them.

Stopped before the setup link, by a lost connection say? Run the last line
again: `install.sh` finds the vault, starts Rootwell again and, while no
account is made, prints the setup link. The same holds for an upgrade and for
going back: the same line, run again, finishes what it began. If it says that
it is running already, a run in the terminal you lost still waits there; it
gives the line that ends that one.

Every `docker` command runs with `sudo`. Adding yourself to the `docker`
group instead is root without a password: anyone with your login could start
a container that reads the vault.

## 2. On your own computer: connect

Rootwell answers over HTTPS on port 4180 of the server's own loopback only.
Open a terminal on your computer, PowerShell on Windows, and run:

```sh
ssh -L 4180:127.0.0.1:4180 you@your-server
```

`install.sh` prints this line with your name and the server's address. Keep
that window open while you use Rootwell.

**Is the address in it not the one you connect to?** Many cloud servers know
only an address of the cloud's own network, such as `172.31.5.4`, which nobody
reaches from outside. Write yours in its place, here and in the line that ends
the browser's warning. `install.sh` says so where it can tell.

**Is your server's SSH on another port than 22?** Then that port goes into the
line too, after `-p`. `2222` is an example:

```sh
ssh -p 2222 -L 4180:127.0.0.1:4180 you@your-server
```

`install.sh` does that by itself. It knows the port your connection reached the
server at. If something in between, such as a router, takes another port and
passes it on, write the one you connect to.

**Do you connect with a line of your own**, with a key file (`-i`) or a name from
`~/.ssh/config`? Add `-L 4180:127.0.0.1:4180` to that line and leave the rest as
it is:

```sh
ssh -L 4180:127.0.0.1:4180 my-server
```

## 3. In your browser: make your account

1. End the browser's warning, once on each computer. What you do in Rootwell is
   encrypted already: the browser warns because Rootwell made its certificate
   itself and your computer does not know it yet. `install.sh` printed one line
   for Windows and one for macOS that end it. Run yours in a second terminal
   window, then close the browser and open it again.
   [`RECOVERY.md`](RECOVERY.md#trust-rootwells-certificate-authority) says what
   the line does, and has the way on Linux and one without SSH. Do not skip this:
   a browser that only passes over the warning also downloads 2.7 MB again on
   every page where you open a file.
2. Open the setup link `install.sh` printed last, or copy it into the page's
   first field. Choose a name and a password of at least 15 characters. Add
   Rootwell to an authenticator app on your phone, enter the code it shows, and
   save the ten recovery codes, which are shown only once: each stands in for the
   phone once, and none of them is the code from the install. Before the first
   account, every page leads there.

No link, or it ran out? This line, on the server, makes a new one:

```sh
cd /etc/rootwell && sudo docker compose stop rootwell && sudo docker compose run --rm maintenance setup-code /data /key/instance.key; sudo docker compose up -d rootwell
```

If you run Rootwell on more than one server, use a browser profile of its own for
each. In one profile they are one site to the browser, since all are
`https://localhost:4180`. The second server is then sent what signs you in to the
first, and if somebody took it over, it can leave a script there that reads your
password and code when you open the first one again. Signing out does not prevent
that.

### If SSH refuses to forward

The browser then does not connect, and the window with the `ssh` line shows
`administratively prohibited`.

`install.sh` asks the server's SSH what your account may forward, with its
`Match` blocks, as for the connection you run it in. If Rootwell's port is
not among it, it asks you one question and shows the file it would write, which
allows your account that one address and nothing more; every other account stays
as it is (ADR 0105). After `yes` it writes the file, has `sshd` check it and
reloads SSH. Open connections stay open. SSH reads all its settings then, so a
change that somebody made to them and never loaded takes effect too. If anything of
that fails or is interrupted, it removes the file again (ADR 0126).

**To take it back**, delete the file and reload SSH: `sudo rm` with the name
`install.sh` showed, then the last of the lines below.

After `no`, or where it cannot do it itself, it prints the lines for you to run. If
SSH does not answer it, it says so and prints none. On a server that refuses with
`AllowTcpForwarding no`, they are these two. Run from another account, they
allow that account the same:

```sh
printf 'Match User %s\n\tAllowTcpForwarding local\n\tPermitOpen 127.0.0.1:4180\n' "$(id -un)" | sudo tee "/etc/ssh/sshd_config.d/00-0-rootwell-$(id -un).conf"
sudo sshd -t && sudo systemctl reload ssh
```

- **The service is called `sshd`** on most systems other than Debian and
  Ubuntu: there the last line ends in `reload sshd`.
- **Some servers take no files from `/etc/ssh/sshd_config.d`:** their
  `/etc/ssh/sshd_config` has no `Include` line for them. There these lines go
  into `/etc/ssh/sshd_config` itself, with your account's name, above its first
  `Match` line, or at its end if it has none:

  ```text
  Match User you
      AllowTcpForwarding local
      PermitOpen 127.0.0.1:4180
  ```

  Then run the last line above, and stay connected until a new connection works.
- **`install.sh` says that SSH has rules that may go by where a connection comes
  from.** These are `Match` lines with `Address`, `Host`, `LocalAddress`,
  `LocalPort` or `RDomain`, in `/etc/ssh/sshd_config` or a file it includes. Take
  its own lines then, not the two above: those hold for every connection of your account, and could open for every place what one may reach, or
  take away what another has. Its own begin with `Match User you Address …` and
  hold only for connections like the one you ran it in: from that address, to that
  address and port of the server. Nothing else changes (ADR 0125).

  Do you sign in from another place too, or did your address change? Run
  `install.sh` again from there. It gives the lines for that place, in a file of
  their own.

  It gives no lines where one of those rules goes by a routing domain (`RDomain`),
  by a name that SSH looks up (`Host` with `UseDNS yes`) or in words it cannot read,
  or where you did not run it over SSH: it cannot know then what your connection
  may do. In the last case, run it again over SSH. In the others, ask whoever wrote
  those rules to let your account reach `127.0.0.1:4180`.
- **`install.sh` said nothing of SSH, and SSH still refuses?** Then the key you sign
  in with may have limits of its own, which `install.sh` does not see. Look at its
  line in `~/.ssh/authorized_keys` on the server: `restrict`,
  `no-port-forwarding` or `permitopen="…"` before the key stop it. With this in
  place of that limit, the key reaches Rootwell's port and no other address:

  ```text
  restrict,pty,port-forwarding,permitopen="127.0.0.1:4180"
  ```

  If somebody else set the limit, ask them first.

## Without a registry

A server that should not reach `ghcr.io` takes the image from the release
instead. These are the same lines, with the image file downloaded, checked on
the same list, and handed to `install.sh`. On Debian 13, and where Docker is
older than 29, do [one thing first](#the-store-docker-keeps-images-in).

<!-- scripts/install-lines-test.sh runs these lines too, without a registry. -->
```sh
V=v0.1.0
cd && mkdir -p "rootwell-${V}" && cd "rootwell-${V}"
for f in install.sh docker-compose.yml "rootwell-image_${V}.tar" SHA256SUMS SHA256SUMS.sig; do for try in 1 2 3; do curl -fsSLO "https://github.com/denyfirst/rootwell/releases/download/${V}/${f}" && break; sleep 2; done; done
echo 'releases@denyfirst.dev ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I releases@denyfirst.dev -n rootwell-release@denyfirst.dev -s SHA256SUMS.sig < SHA256SUMS && awk -v v="${V}" 'BEGIN { w["install.sh"]; w["docker-compose.yml"]; w["rootwell-image_" v ".tar"] } length($1) == 64 && $1 !~ /[^0-9a-f]/ && $0 == $1 "  " $2 { n[$2]++ } END { for (f in w) if (n[f] != 1) exit 1 }' SHA256SUMS && sha256sum --ignore-missing -c SHA256SUMS && test -f install.sh && test -f docker-compose.yml && test -f "rootwell-image_${V}.tar" || { rm -f install.sh docker-compose.yml "rootwell-image_${V}.tar"; echo 'STOP: the download did not verify and was removed'; }
rm -f allowed_signers SHA256SUMS SHA256SUMS.sig
sudo sh install.sh --version="${V}" --image="rootwell-image_${V}.tar"
```

`install.sh` loads the image and checks that it is the one the compose file
names, then goes on as above.

### The store Docker keeps images in

Docker has two stores for images, and only the newer one, containerd's, can
load the image file. A new installation of Docker 29 uses it. Debian 13's own
Docker, any Docker from 25 to 28, and one upgraded to 29 from those keep to
the older one. There `install.sh` refuses the image file before it changes
anything. The way with a registry works on both.

To change the store:

1. If Rootwell runs on this server already, take its container down. The vault
   and its key stay where they are, and the lines above start it again:

   ```sh
   (cd /etc/rootwell && sudo docker compose down)
   ```

2. Turn the newer store on. Where Docker has a settings file, this writes
   nothing, and you add the setting to that file:

   ```sh
   sudo mkdir -p /etc/docker && sudo test ! -e /etc/docker/daemon.json && echo '{ "features": { "containerd-snapshotter": true } }' | sudo tee /etc/docker/daemon.json
   ```

3. If Docker is installed already, restart it:

   ```sh
   sudo systemctl restart docker
   ```

**Docker then no longer shows or starts the images and containers it had.**
They stay on the disk, and are back when the setting is taken out. On a
server that runs other containers, use the way with a registry instead.

With this store, `docker image prune -a` on Docker 25 and 26 also removes the
image Rootwell runs, and Rootwell then does not start again. The lines above,
with the release it runs, load the image and start it.

## Where it lives

| What | Where |
| --- | --- |
| Compose file, its settings (`.env`) and the release it runs (`release`) | `/etc/rootwell` |
| Instance key | `/etc/rootwell/key` |
| Vault | `/srv/rootwell/data` |
| Backups to restore from | `/srv/rootwell/backup` |
| The program that puts certificates in their place on this server | `/usr/local/sbin/rootwell-deliver` |
| Which files it may replace, one file for each website | `/etc/rootwell/delivery` |
| The folder in which Rootwell reaches it | `/srv/rootwell/delivery` |

The backup directory is on the same disk as the vault: it guards against a
bad change, such as an upgrade, not against losing the disk. Keep backups
you rely on off this server too.

The key is kept apart from the vault so that a copy of the data never
carries it. A backup of the whole server, or `etckeeper`'s history of
`/etc`, holds both: keep such a copy as you keep the key, or leave
`/etc/rootwell/key` out of it.

If you change a directory in `.env`, write it as `install.sh` does: on a line
of its own, once, with letters, digits and `/ . _ -` only, no `/` at its end,
and no quotes, spaces or comment after it. A comment goes on its own line.
Docker Compose
takes other forms too, but `install.sh` refuses them rather than read another
directory than Compose mounts. It also refuses an override that mounts
anything into Rootwell's containers, or the data, the key or the backups from
elsewhere: a vault it does not see is one it would not copy.

Rootwell's commands run in `/etc/rootwell`, with `sudo`:

```sh
cd /etc/rootwell
sudo docker compose logs rootwell
```

Docker keeps the last 30 MB or so of Rootwell's output, in three files, and
drops the oldest. Every connection that fails its handshake can add a line,
so Rootwell writes at most ten of those a minute and counts the rest. The
line with the authority's fingerprint is written at every start: after a
long flood of broken connections it may be gone, and
`sudo docker compose restart rootwell` writes it again.

## Reach Rootwell from another machine

To open Rootwell from the LAN or a VPN without SSH, add the server's address,
and any DNS name that leads to it, to Rootwell's names. `192.168.1.5` is an
example:

```sh
cd /etc/rootwell
sudo docker compose stop rootwell
sudo docker compose run --rm -T maintenance serving-names /data /key/instance.key 192.168.1.5
sudo docker compose run --rm -T maintenance authority /data /key/instance.key | sudo tee rootwell-ca.pem >/dev/null
printf 'services:\n  rootwell:\n    command: ["serve", "/data", "/key/instance.key", "/assets", "--listen", "192.168.1.5"]\n' | sudo tee docker-compose.override.yml
sudo docker compose up -d rootwell
```

- `serving-names` makes a **new certificate authority** and prints its
  fingerprint. The line after it puts the new one where
  [the line that trusts it](RECOVERY.md#with-ssh-to-the-server) takes it from.
  On every computer, remove the old one first, then trust the new one: both have
  the same name.
- If the server has a firewall, let your own network reach port 4180, and nobody
  else.
- Docker Compose reads `docker-compose.override.yml` beside the compose file,
  and an upgrade leaves it alone.
- Then open `https://192.168.1.5:4180`. The rules for names are in
  [`RECOVERY.md`](RECOVERY.md#reach-rootwell-from-another-machine).

If your browsers trust a certificate you have already, Rootwell can use it, and
nothing has to be trusted on each computer. Add it with its key on the
**Certificates** page, choose it on the **Installation** page with the name you
will use, and have that name lead to the server. Then only the address is left to
set:

```sh
cd /etc/rootwell
printf 'services:\n  rootwell:\n    command: ["serve", "/data", "/key/instance.key", "/assets", "--listen", "192.168.1.5"]\n' | sudo tee docker-compose.override.yml
sudo docker compose up -d rootwell
```

`https://localhost:4180`, through SSH, opens as before, whatever happens to that
certificate. More is in
[`RECOVERY.md`](RECOVERY.md#with-a-certificate-of-your-own).

## Certificates of websites on this server

From `v0.2.0` on, Rootwell can keep the certificate of a website up to date by itself when the
website runs on this same server. What Rootwell may replace, you say here once
for each website, as root:

```sh
sudo /usr/local/sbin/rootwell-deliver add
```

It shows the certificates that nginx, Apache and HAProxy use here, and asks
which one Rootwell is to keep up to date. The settings of your web server stay as
they are. Then open the certificate in Rootwell and choose
**Put it on this server**.

- `sudo /usr/local/sbin/rootwell-deliver list` shows what it keeps up to date, and
  `remove` with the name of one, in place of `list`, ends that. The files stay,
  and your website goes on with them.
- Does another program, a mail server say, read the same files? `add` offers to
  have that one told too.
- If `list` says that nothing listens for Rootwell, `repair` in its place mends
  that.
- It needs systemd, as Debian and Ubuntu have it. A website in a container of Docker's
  works too. After such a container was made anew, run `repair` if the page says
  that the website does not show the new certificate. With containers that are not
  Docker's, name the service that runs yours, and press Enter when you are asked for
  the port.
- Rootwell itself sees none of these files. All it can say is which of its
  certificates is for which of the places you made; the program looks at each one
  before it takes it
  ([ADR 0136](adr/0136-a-certificate-is-put-in-its-place-on-the-server.md)).

On other servers you install a new certificate yourself. The **Renewals** page
and the alerts say when there is one.

## Backups and recovery

Backups, restore, a move to another server, a lost phone or password, a lost key
file and a new instance key are in
[`CONTAINER-RECOVERY.md`](CONTAINER-RECOVERY.md). Run its
commands with `sudo`, in `/etc/rootwell`. Docker Compose reads the
directories from the `.env` file there, but the shell does not: where a step
needs them in the shell, or moves Rootwell to another directory, that page
shows the server's lines too.

Make a backup from the **Installation** page and keep it off this server,
apart from the recovery code.

## Upgrading

Download a backup from the Installation page first. Then paste the install
lines again, in your home directory, with `V` set to the release you are
moving to. `install.sh` finds the vault and upgrades it instead:

1. it fetches the new image before it stops anything, so a failed fetch
   changes nothing;
2. it stops Rootwell and copies the vault to
   `/srv/rootwell/backup/rootwell-before-V.db`. If the copy cannot be made,
   a full disk say, nothing else changes and the release it stopped starts
   again;
3. it keeps the compose file of the release it leaves, as
   `/etc/rootwell/docker-compose-OLD.yml`, writes down in
   `/etc/rootwell/last-step` which upgrade this is, puts the new compose file
   in place and starts it. If these cannot be written, nothing else changes
   either. `rootwell-deliver` is always the one of the release that runs;
4. once the new release runs, it removes every Rootwell image no container
   uses, picked by the label each one carries, so no other image on the
   server is touched, and the vault copies and compose files earlier upgrades
   left: only this upgrade's stay, the ones going back starts from.

That copy holds the vault as it was, with every key in it then, also those
you delete afterwards. Once the new release runs well, remove it; the next
upgrade removes it too. `install.sh` prints the line.

The data, the key, the account and `docker-compose.override.yml` stay.
Sessions live in memory, so everyone signs in again. `install.sh` refuses a
release older than the one running: go back as below instead. It also refuses
to go on, and changes nothing, if the data directory holds no vault although
Rootwell has run there, such as when its disk is not mounted, or if
`/etc/rootwell/release` does not say which release runs.

If the new release does not start, or the upgrade was stopped, run its lines
again or go back as below. Until one of these is done, `install.sh` refuses
every other release: put over this one, it would take the way back to the
release that worked.

## Going back

Never start an older release on a vault a newer one has opened. `install.sh`
goes back to the release the last upgrade left, on the copy of the vault that
upgrade made. Go to the folder of the release the server runs, in your home
directory:

```sh
cd ~ && cd "rootwell-$(cat /etc/rootwell/release)"
```

Then, in that folder:

```sh
sudo sh install.sh --back
```

If the folder is gone, paste the install lines of the release that runs once
more first; they start it again and change nothing else.

- It finds out itself which release and which copy these are, and checks both
  before it stops anything.
- That release's own `restore` writes the copy into a new, empty directory
  beside the data directory, such as `/srv/rootwell/data-vX.Y.Z`, and keeps
  it only if everything in it opens with the key file. If it does not, the
  release that ran starts again.
- The certificates come back as they were before the upgrade; anything done
  after it is not in the copy. A certificate that Rootwell got since then stays on
  the website, but nobody is reminded of its end: write its day down, or add it again.
- Do not restore a backup the newer release made under the older one: it may not show
  the certificates in it.
- If Rootwell renewed certificates by itself, that waits now, as after any
  restore: press **Go on with renewals** on the Renewals page.
- `v0.1.0` renews nothing by itself and puts nothing in its place. Websites keep
  the certificate they have.
- The upgrade removed the older image: Docker fetches it again by its
  digest. A server that should not reach `ghcr.io` takes that release's image
  file, with `--image=` and its path after `--back`.
- The data directory the newer release used stays, with every key in it.
  `install.sh` prints the line that removes it, for once you are sure.
- Stopped half way, by a lost connection say? Run the last line again, in the
  same folder. Until the older release is in place again, `install.sh` refuses
  every other line; from then on each line says which vault it goes on with.
  Run again after it is done, `--back` starts the same release: it never goes
  back a second one.

## Removing it

**This deletes every certificate and private key Rootwell holds.** Download a
backup first and keep the recovery code if you may want them again. The last line
removes every `rootwell-v*` folder in your home directory, a newer release you
downloaded to install again included:

```sh
cd /etc/rootwell && sudo docker compose down
for f in delivery/*.json; do test ! -e "$f" || { f="${f##*/}"; sudo /usr/local/sbin/rootwell-deliver remove "${f%.json}"; }; done
sudo docker image prune -a -f --filter label=org.opencontainers.image.source=https://github.com/denyfirst/rootwell
cd && sudo rm -rf /srv/rootwell /etc/rootwell /usr/local/sbin/rootwell-deliver && rm -rf rootwell-v*
```

That removes the container, every Rootwell image (an older or newer one
left by going back too, picked by the label each one carries), the vault,
the key file, the backups on this server and the downloads. The second line ends
what Rootwell did for websites on this server. They keep the certificate and key they
have, and from then on nobody renews them. If you moved a
directory in `.env` to a place outside `/srv/rootwell` and `/etc/rootwell`, it is
still there: look at `grep _DIR= /etc/rootwell/.env` before the lines, and remove it
too. Docker stays. Then remove Rootwell's authority from
every computer that trusted it, where
[`RECOVERY.md`](RECOVERY.md#trust-rootwells-certificate-authority) says.

If `install.sh` allowed your account Rootwell's port in SSH, this takes that back
too:

```sh
sudo find /etc/ssh/sshd_config.d -name '00-0-rootwell-*.conf' -delete
sudo sshd -t && sudo systemctl reload ssh
```

On systems other than Debian and Ubuntu the last word is `sshd`.

To install again, remove first, then paste the install lines.
