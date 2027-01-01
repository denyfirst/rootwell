# Rootwell recovery on Linux

**Status:** development design.

- What opens an installation:
  - the **instance key file** opens the vault, `rootwell.db`, which holds the
    certificates, their keys and the account. Its **recovery code** rebuilds
    the key file;
  - a person signs in with a **name and password**, then a **code from the
    phone**. Each of ten **recovery codes** stands in for the phone once, and
    a **passkey**, if you add one, stands in for it every time;
  - a **setup code**, made on the server, sets up the account, or replaces a
    lost password or phone.
- Browsers reach Rootwell over HTTPS once they trust its own **certificate
  authority**, which it keeps in the vault.
- A **backup** is downloaded from the **Installation** page while Rootwell
  runs. Restoring one, moving to a new instance key and showing the key's
  recovery code again are done on the server, with the service stopped.
- `rootwelld` runs only on Linux, or in its container.

Codes are never accepted as command arguments or environment variables:
`key-restore`, and `restore` without a key file, ask for the recovery code on
the local terminal, and `init`, `setup-code`, `key-rotate` and `key-export`
print their codes there. Keep codes out of shell history, chat, tickets and
logs, and protect the terminal's scrollback.

## Setup

The key file lives in its own private directory, **outside** the data
directory, so a copy of the data never carries its key. `init` and `serve`
refuse a key file inside the data directory.

```text
install -d -m 0700 /private/rootwell-key
rootwelld init /private/rootwell-data /private/rootwell-key/instance.key
```

`init` shows two things:

1. the **instance key's recovery code**: `RW1-` and groups of letters and
   digits. Type `SAVED`, in capitals or not, once it is kept; anything else is
   asked about again. Only then does `init` write the key
   file (`0600`) and create the vault. It never replaces an existing key file
   or installation.
2. a **setup link** for the first account. It works once, for 24 hours.
   In a browser that reaches Rootwell at another address, put that address in
   place of `localhost:4180`.

Keep the recovery code offline, apart from this host and from every backup. It
is the key file's only backup. **Losing both the key file and the code loses
every saved certificate and key.**

Then start the service:

```text
rootwelld serve /private/rootwell-data /private/rootwell-key/instance.key web/workbench
```

On its first start, `serve` makes Rootwell's own certificate authority. At
every start it prints where it answers and the authority's SHA-256
fingerprint. An installation from before HTTPS keeps its accounts and
certificates, and gets its authority at its next start. Trust the authority
in your browser first ([below](#trust-rootwells-certificate-authority)), then
open the setup link on the same host. Before the first account, every page
leads to `/setup`, where the code can be typed too. Once there is an account,
`/setup` says so and leads to signing in.

1. Choose a name, and a password of at least 15 characters, twice. The link
   has filled in the code.
2. Scan the QR code with an authenticator app on your phone, or type the key
   shown under it. Enter the six-digit code the app shows. Only now is the
   account saved.
3. Copy or download the ten recovery codes, and keep them apart from the
   phone. They are shown only this once.

You are then signed in. Each later sign-in takes the name, the password and a
code from the phone.

If the setup link runs out first, stop the service and make a new one:

```text
rootwelld setup-code /private/rootwell-data /private/rootwell-key/instance.key
```

## Trust Rootwell's certificate authority

**What you do in Rootwell is encrypted already, with or without this step.**
Rootwell speaks only HTTPS, with TLS 1.3, on port 4180, and over SSH it is
encrypted twice. The browser warns all the same, because of one question it
cannot answer: who made this certificate? Rootwell did, by itself, on your
server, and your computer does not know Rootwell's certificate authority yet.

This step tells it. The warning ends, and from then on it means something: that
something else answers in Rootwell's place. Do it once on each computer you use
Rootwell from. It is for you alone, not for others who use the computer, and the
authority is good for Rootwell's own addresses and for no website. If you trust the
authorities of two servers with Rootwell, each is good for `localhost`: the browser
then does not warn when one of them answers in the other's place.

If you open Rootwell over a LAN or VPN address instead of SSH, do this before
you sign in there: until then nothing tells you that it is your server that
answers.

### With SSH to the server

At its end `install.sh` printed one line for Windows and one for macOS, with your
server's address in it. They take the authority from a file on the server over
SSH, so there is nothing to download and nothing to compare. The lines below do
the same on any other day. They ask what you type after `ssh` to reach the
server, such as `my-server`, or `-p 2222 ada@192.0.2.10`. Paste them on your own
computer, in a window that is not connected to the server.

**On Windows**, in PowerShell. Windows then asks, in a window named Security
Warning that can open behind the others: answer **Yes** if it names
`Rootwell local authority`.

```powershell
& {
  $server = (Read-Host 'What do you type after ssh to reach the server') -replace '^\s*ssh\s' -split '\s+' -ne ''
  $file = "$env:TEMP\rootwell-ca-$(Get-Random).pem"
  ssh $server cat /etc/rootwell/rootwell-ca.pem | Out-File -Encoding ascii $file
  if ($LASTEXITCODE -ne 0 -or -not (Get-Item $file -ErrorAction Ignore).Length) { return 'STOP: SSH did not bring the file. Nothing was trusted.' }
  Import-Certificate -FilePath $file -CertStoreLocation Cert:\CurrentUser\Root
}
```

**On macOS**, in Terminal. macOS asks for your password:

```sh
sh -c '
  printf "What do you type after ssh to reach the server? "; read -r server
  file=${TMPDIR:-$HOME}/rootwell-ca.pem
  ssh ${server#ssh } cat /etc/rootwell/rootwell-ca.pem >"$file" || { echo "STOP: SSH did not bring the file. Nothing was trusted."; exit; }
  security add-trusted-cert -r trustRoot -p ssl -k "$HOME/Library/Keychains/login.keychain-db" "$file"
'
```

Chrome, Edge and Safari take it from there, and so does Firefox unless you
switched off its setting to trust what you install in the system.

**On Linux** each browser keeps its own list, so this only brings the file:

```sh
sh -c '
  printf "What do you type after ssh to reach the server? "; read -r server
  ssh ${server#ssh } cat /etc/rootwell/rootwell-ca.pem >"$HOME/rootwell-ca.pem" || { echo "STOP: SSH did not bring the file. Import nothing."; exit; }
  echo "Import this file: $HOME/rootwell-ca.pem"
'
```

- **Firefox:** in Settings, under Privacy & Security, open **View
  Certificates**, then **Authorities**, then **Import**, and let it identify
  websites.
- **Chrome, Chromium and those built on them:** open
  `chrome://settings/certificates` and import it as a trusted certificate.

Then close the browser, all its windows, and open Rootwell again: the warning is
gone.

`install.sh` writes that file at every install and upgrade. Is there none on the
server? This line, there, writes it:

```sh
cd /etc/rootwell && sudo docker compose stop rootwell && sudo docker compose run --rm -T maintenance authority /data /key/instance.key | sudo tee rootwell-ca.pem >/dev/null; sudo docker compose up -d rootwell
```

### Without SSH to the server

The browser downloads the authority then, over the very connection it warns
about, so it is checked against the fingerprint from the server:

1. Have its SHA-256 fingerprint at hand. `install.sh` printed it at its end, and
   `rootwelld` prints it at every start. This line shows it again, on the server
   where `install.sh` put Rootwell:

   ```sh
   cd /etc/rootwell && sudo docker compose logs --no-log-prefix rootwell | grep -A1 'fingerprint is' | tail -n 1
   ```

2. Open `https://localhost:4180/rootwell-ca.pem`, with the name or address you
   use in place of `localhost`. The browser warns that it does not know
   the certificate; this one time, that is expected. Continue, and it downloads
   the authority. Do not sign in yet. Is there no way to continue? A browser that
   opened Rootwell at a name such as `rootwell.lan` before gives none there: use
   the server's address in place of the name.
3. Paste the lines for your system below into a terminal on the computer you
   browse from. They ask for the fingerprint, look among your downloads for the
   file that has it, and trust that one alone. `STOP` means that nothing was
   trusted: download the file again, and if it says `STOP` once more, something
   else answered.
4. Close the browser, all its windows, and open Rootwell again: the warning is
   gone.

**On Windows**, in PowerShell. Windows then asks once more, in a window named
Security Warning that can open behind the others: answer **Yes** if it names
`Rootwell local authority`.

```powershell
& {
  $want = (Read-Host 'Paste the fingerprint from the server').Trim()
  $folder = (New-Object -ComObject Shell.Application).Namespace('shell:Downloads').Self.Path
  foreach ($file in Get-ChildItem "$folder\rootwell-ca*") {
    try { $ca = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $file.FullName } catch { continue }
    $sum = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($ca.RawData)).Replace('-', ':')
    if ($sum -eq $want) { return Import-Certificate -FilePath $file.FullName -CertStoreLocation Cert:\CurrentUser\Root }
  }
  "STOP: no rootwell-ca file in $folder has that fingerprint. Nothing was trusted."
}
```

**On macOS**, in Terminal. macOS asks for your password:

```sh
sh -c '
  printf "Paste the fingerprint from the server: "; read -r want
  for file in "$HOME"/Downloads/rootwell-ca*; do
    sum=$(openssl x509 -in "$file" -noout -fingerprint -sha256 2>/dev/null) || continue
    [ "${sum#*=}" = "$want" ] || continue
    security add-trusted-cert -r trustRoot -p ssl -k "$HOME/Library/Keychains/login.keychain-db" "$file"
    exit
  done
  echo "STOP: no rootwell-ca file in Downloads has that fingerprint. Nothing was trusted."
'
```

**On Linux** these lines only find the right file, to be imported as above:

```sh
sh -c '
  printf "Paste the fingerprint from the server: "; read -r want
  folder=$(xdg-user-dir DOWNLOAD 2>/dev/null) || folder=$HOME/Downloads
  for file in "$folder"/rootwell-ca*; do
    sum=$(openssl x509 -in "$file" -noout -fingerprint -sha256 2>/dev/null) || continue
    [ "${sum#*=}" = "$want" ] || continue
    echo "This is the one, import it: $file"
    exit
  done
  echo "STOP: no rootwell-ca file in $folder has that fingerprint. Import none of them."
'
```

### Afterwards

A file you checked can be copied to your other computers. To stop trusting it,
delete **Rootwell local authority**: on Windows in `certmgr.msc`, under Trusted
Root Certification Authorities; on macOS in Keychain Access, under login; on
Linux where you imported it.

A browser that passes over the warning instead keeps nothing large from
Rootwell. It then downloads the engine, 2.7 MB, again on every page where you
open a file, which takes seconds over a slow line.

The authority lasts ten years and can sign only for this installation's
names. It publishes no revocation list, so on Windows `curl` and other
command-line tools that use the system's TLS (schannel) need
`--ssl-no-revoke` for Rootwell; browsers do not.

## Reach Rootwell from another machine

By default Rootwell answers only on this host: `localhost`, `127.0.0.1` and
`::1`. To reach it over the LAN or a VPN, give it the names people will type,
then the address to listen on. `192.168.1.5` and `rootwell.lan` are examples:

```text
# stop rootwelld serve first
rootwelld serving-names /private/rootwell-data /private/rootwell-key/instance.key 192.168.1.5 rootwell.lan
rootwelld serve /private/rootwell-data /private/rootwell-key/instance.key web/workbench --listen 192.168.1.5
```

- `serving-names` takes IP addresses and DNS names of at least two labels,
  such as `rootwell.lan`; no wildcards, no one-word names, and at most 16
  names with the three loopback ones included. It replaces the names given
  before; with none, Rootwell goes back to this host only.
- The new authority signs for exactly those names, never for names below
  them: `rootwell.lan` does not let it sign for `mail.rootwell.lan`.
- **Every change of names makes a new authority**, since an authority's names
  are fixed. `serving-names` prints its fingerprint. On every computer, remove
  the old one first, then trust the new one, as above: both have the same name.
  On a server set up by `install.sh`, first put the new one where the line above
  takes it from ([container recovery](CONTAINER-RECOVERY.md#reach-rootwell-from-another-machine)).
- `--listen` takes an IP address of this host that the names cover; repeat it
  for another. Loopback is always there; `0.0.0.0`, `::` and a multicast
  address are refused. An address not covered is not listened on, and
  Rootwell says so at its start. It never listens on every address.
- A DNS name must lead to that address: through your DNS, or each computer's
  hosts file.
- Open `https://192.168.1.5:4180` or `https://rootwell.lan:4180`. On these
  names the browser also remembers to use only HTTPS, for a year.
- Do not expose Rootwell to the internet.

### With a certificate of your own

If your browsers trust a certificate you have, from your company's authority or
a public one, Rootwell can be opened with it. Nothing then has to be trusted on
each computer, and no `serving-names` is needed.

1. Keep the certificate in Rootwell with its key: **Certificates**, **Add
   certificate**. Or make a request on the **Request** page, and add the
   certificate you get for it. Add its issuers' certificates with it, the full
   chain: Rootwell sends what it has, and some browsers refuse a certificate
   that comes without them.
2. On the **Installation** page, under **A certificate of your own**, choose it,
   and the name you will open Rootwell at. Take a name for Rootwell alone, such
   as `rootwell.example.com`: browsers use only HTTPS for it from then on, on
   every port. A name given with `serving-names` keeps Rootwell's own
   certificate and is refused here; to use it, run `serving-names` again
   without it.
3. Have that name lead to the server: through your DNS, or each computer's
   hosts file.
4. Start `serve` with `--listen` and the server's address, as above. In
   Docker, `compose.override.yaml` does it
   ([container recovery](CONTAINER-RECOVERY.md#reach-rootwell-from-another-machine)).
5. Open `https://rootwell.example.com:4180` and sign in there.

- `https://localhost:4180` keeps Rootwell's own certificate, through SSH too.
  Should yours end or be the wrong one, open Rootwell there and choose another.
- When a newer certificate takes its place in Certificates, Rootwell shows that
  one by itself. That is so for one that **Renew** brought, and for one that you
  add with its key and with **Take the place of** left ticked. It reminds you
  before it ends, as for every certificate, if alerts are set up.
- Where the newer one does not fit, the one in use stays, with its reminders,
  and the **Installation** page says why: it has no key here, it is not for that
  name, or it came without its issuers' certificates.
- Issuers' certificates cannot be added to a certificate that is kept here
  already. Add the full chain with the next one. If you cannot wait: in
  Certificates, download it **For nginx and Apache** and unpack the file, choose
  **Stop using it** on the Installation page, delete it, and add it again: the
  certificate, its key and its issuers' certificates together.
- Where you can choose, take a certificate for this one name rather than a
  wildcard: its key stays open in Rootwell's memory while it is used.
- **Stop using it** goes back to Rootwell's own certificate alone.

## Passkeys

A passkey lets a device, such as the computer you sign in from or a security
key, stand in for the phone code. The device asks for your fingerprint, your
face or its PIN, and the passkey cannot be used on a site that only looks
like Rootwell. It is optional. The phone stays, and it is the way back when
a passkey is lost. End the browser's warning first
([above](#trust-rootwells-certificate-authority)): on a page they warn about,
browsers may refuse passkeys.

- **Add one** on the **Account** page: type a name you will recognise, such
  as `Work laptop`, choose **Add a passkey** and follow the browser. It asks
  for a code from the phone first, unless you entered one in the last ten
  minutes. An account keeps up to ten passkeys.
- **Sign in** with the name and password, then choose **Use a passkey
  instead**. When Rootwell asks for a code before a change, such as a key
  download, its dialog offers **Use a passkey** too.
- **One name only.** A passkey works only on the name it was added on: one
  added on `https://localhost:4180` does not work on
  `https://rootwell.lan:4180`. Add one on each name you use. Browsers allow
  no passkeys on an IP address such as `192.168.1.5`; use a DNS name for the
  LAN.
- Adding or removing a passkey signs out every other browser.

## Lost phone

Sign in with a recovery code in place of the phone code; each one works once.
Then, on the **Account** page:

- **Move to a new phone** adds Rootwell to the new phone. The old phone's
  codes stop working.
- **Make new codes** replaces the recovery codes, if few are left. The old
  ones stop working.

Either one signs out every other browser.

## Lost passkey device

Sign in with a code from the phone, or a recovery code, as before. Then, on
the **Account** page, **Remove** the lost device's passkey; that signs out
every other browser. Until then, whoever holds the device still needs your
password and the device's fingerprint, face or PIN.

## Lost password, or lost phone and recovery codes

Make a setup code for the account, with the service stopped. Give the
account's name; `ada` is an example. Any other name is refused, and the refusal
says which name the account has:

```text
# stop rootwelld serve first
rootwelld setup-code /private/rootwell-data /private/rootwell-key/instance.key ada
```

- Start the service and open the link it printed: it fills in the code and
  the name. Choose a new password. Then add the phone and save the new
  recovery codes, as at the first setup.
- This replaces the password, the phone and the recovery codes, removes
  every passkey, since the device that holds one may be lost too, and signs
  out every other browser. Certificates are not touched. Add passkeys again
  afterwards if you want them.
- The code works once, for 24 hours, and only for that name. A newer code
  replaces it.
- Without a name, `setup-code` makes a code for the first account; once an
  account exists, it refuses.

The setup page shows the line for a server where `install.sh` put Rootwell, with
your name in it: on the sign-in page, open **A setup link from the server**.

Anyone who can run `rootwelld` as the service user can do this. It is the way
back from the server itself.

## Backup

On the **Installation** page, in the menu under Account, choose **Download a
backup**. Rootwell asks for a code from the phone, a recovery code or a
passkey, unless you entered one in the last ten minutes, and the browser
saves `rootwell-backup-<date and time>.db`. Rootwell keeps running.

- A backup is a copy of the whole vault, made in one step while Rootwell
  works, so it is consistent. It holds every certificate and key, the
  account, its passkeys and Rootwell's certificate authority, all sealed.
- It holds no instance key: it opens only with the key Rootwell had when the
  backup was made, or that key's recovery code. Store backups somewhere
  safe, off this server, and apart from the code.
- Without the key, a backup still shows its shape: how many records of each
  kind it holds, which certificates have a saved key, and roughly how large
  each record is. It never shows their content. Keep it as private as the
  vault.
- Make a new backup after changes you want to keep. Rootwell makes no
  automatic backups.
- A backup keeps what the vault held when it was made: a key deleted in
  Rootwell later is still in it. Rootwell's own file no longer holds the key
  once the delete is done. Only when the disk had no room to write the file
  anew does the key, still sealed, stay in it until the next change, stop or
  start that can.

The page hands out up to 64 MiB. For a larger vault, or without a browser,
copy the vault file on the server with the service stopped; a copy made while
it runs may be incomplete:

```text
# stop rootwelld serve first
cp -a /private/rootwell-data/rootwell.db /private/backup/rootwell-backup-2026-11-24.db
```

**Never copy the key file to the backup location.** The recovery code, kept
apart, is the key's backup.

## Restore

`restore` puts a backup into a new, empty data directory, **never the live
one**. Stop the service first, then start it on the restored directory:

```text
# stop rootwelld serve first
rootwelld restore /private/backup/rootwell-backup-20261124T120000Z.db /private/rootwell-data-restored /private/rootwell-key/instance.key
rootwelld serve /private/rootwell-data-restored /private/rootwell-key/instance.key web/workbench
```

- It makes the directory, `0700`, if it is missing, and refuses one that is
  not empty. Keep the old directory until the restored Rootwell works.
- It keeps the backup only if it opens with the key and every record in it
  opens too; otherwise it leaves nothing in the directory. A damaged or
  changed backup is refused whole, and `restore` says so: restore another
  one. A backup opens only with the key the vault had when it was made:
  after a [key rotation](#move-to-a-new-instance-key), an older backup needs
  the old key, or its old recovery code.
- **Restore with the release that made the backup, or a newer one.** An older
  release may open a newer backup and then not show its certificates.
- **If the key file is lost too,** name a key file that does not exist yet,
  in a `0700` directory (`install -d -m 0700 /private/rootwell-key`).
  `restore` asks for the instance key's recovery code, and writes the key
  file from it once the backup opens with it.
- A copy made on the server restores the same way: give its `rootwell.db`.
- The account comes back as it was when the backup was made: sign in again,
  with the password and phone of that time. If those are lost, make a setup
  code with the account's name. Its passkeys come back as they were too: on
  the Account page, remove again any you removed since the backup.
- **Recovery codes used since the backup work again, and so does the phone
  of that time.** `restore` says so. On the Account page, **Make new
  codes**, and **Move to a new phone** if you changed phones since.
- The certificate authority and its names come back as they were too. If the
  names changed after the backup was made, trust that older authority again,
  or run `serving-names` to make a new one. The lines for a server set up by
  `install.sh` ([container recovery](CONTAINER-RECOVERY.md#restore-on-a-clean-volume))
  also put it where the line that ends the browser's warning takes it from.
- On another server, or without the key file:
  [Move to another server](CONTAINER-RECOVERY.md#move-to-another-server).
- An older backup brings back certificates deleted since; Rootwell does not
  detect that.

## If the vault file is damaged

A failing disk or a copy that stopped half way can damage `rootwell.db`.
Rootwell then does not start, and every command says that the file is
damaged: the key is not the reason, and no key or recovery code mends it.
Nothing in the file is changed. Keep the data directory as it is, check the
disk, and [restore](#restore) the newest backup into a new one.

If a command or the log says instead that the file has a flaw that writing it
anew mends, the disk of the data directory is most likely full: make room, and
start Rootwell again. It mends the file by itself. A note that the file could
not be written anew, after a command that did its work, means the same: make
room, and the next start does it.

## Move to a new instance key

Move to a new instance key when the key file or its recovery code may have
been seen or copied:

```text
# stop rootwelld serve first
rootwelld key-rotate /private/rootwell-data /private/rootwell-key/instance.key
```

- It shows the new key's recovery code once. Type `SAVED` once it is kept;
  until then nothing changes.
- It then moves the vault to the new key in one step, rewrites the vault's
  file so nothing left in it opens with the old key, and puts the new key
  file in place of the old one. From then on only the new key, or its new
  code, opens Rootwell. If rewriting the file fails, it says so: run
  `key-rotate` once more. Everything in the vault stays as it was: accounts,
  passkeys, certificates, and the recovery and setup codes not yet used.
- **Backups made before keep opening with the old key and its old recovery
  code only.** Keep the old code as long as you keep those backups, and make
  a new backup after rotating. Remove the copies you no longer need, such as
  a copy of the vault file made on the server before an upgrade. A rotation
  cannot reach a copy already taken: whoever holds one with the old code can
  still open it.
- If it is interrupted, it leaves `instance.key.new` beside the key file, and
  the next `key-rotate` refuses and says what to do. If `serve` does not
  start with `instance.key`, the vault moved already: rename
  `instance.key.new` to `instance.key`. Otherwise remove `instance.key.new`
  and rotate again.

## If a copy may have been taken

Rotation protects what is written after it. A copy of the vault, a backup
or a copy of the data directory, opens with the key it was made under. If
such a copy may be in other hands with that key file or its recovery code,
treat everything in it as known.

- **If Rootwell renewed certificates by itself, first delete its DNS keys where
  they were made:** at deSEC, Amazon, Azure or your DNS server. Whoever has one
  can get certificates for your names.
- **If somebody was on the server itself,** and did not only take a copy, set up
  a new one and go on there
  ([Move to another server](CONTAINER-RECOVERY.md#move-to-another-server)). What
  they changed on the old one cannot be known.

The order below keeps Rootwell running with new secrets:

1. [Move to a new instance key](#move-to-a-new-instance-key).
2. On the **Account** page, **Change password**, which signs everybody else out,
   **Move to a new phone** and **Make new codes**. Remove each passkey you did
   not add yourself. This comes before any other new secret: who can still sign in
   could take those too.
3. Make a new certificate authority: run `serving-names` with the names
   Rootwell answers on now, or with none for this host only
   ([above](#reach-rootwell-from-another-machine)). Every run makes a new
   one. On a server set up by `install.sh`, put it into the file that the line
   for browsers takes it from
   ([container recovery](CONTAINER-RECOVERY.md#reach-rootwell-from-another-machine)):
   until then that line brings the old one, whose key is in the copy. Then, on
   every computer, remove the old one and trust the new one.
4. If Rootwell renews certificates by itself, open **Somebody may have a copy
   of this server or of a backup** on the **Renewals** page, under **Let's
   Encrypt**, and do the steps there, in this order:
   1. **Replace** beside each DNS key, and delete the old one where it was made.
   2. **Make a new key** for the account at Let's Encrypt. If Rootwell says that
      Let's Encrypt does not know its account any more, somebody was faster and
      took it. Agree to the terms there again: that makes another account, with a
      key nobody else has.
   3. Put the **CAA record** the page shows at each of your domains. With an old DNS
      key somebody may have proven your names for an account of their own, and
      Let's Encrypt goes on believing that for a while. The record lets in the
      account of this Rootwell alone. If you had put one there before and the
      account is another now, the record has to be the new one.
   4. **Replace them all.** Each certificate Rootwell renews comes anew, with a new
      key. Put it on every server that uses the old one, unless Rootwell does that
      by itself, and press **It is installed**. Only then does Rootwell have the old
      one revoked. If somebody uses one already, press **Revoke now** beside it: then
      browsers may refuse a website that still shows it.
5. Rootwell may hold keys of certificates that it does not renew. Before **Replace
   them all** it says how many, and **Certificates** lists them. For each of these make
   a new key and certificate, put them on the servers that use them, and have the old
   certificate revoked by whoever issued it. Do the same for the old one of a certificate that you once brought yourself and
   that Rootwell renews now: Rootwell has only those revoked that it got itself.
6. Change the mail password and the Telegram bot token where they were
   made, then save the new ones on the **Alerts** page.
7. Cancel each certificate request still waiting for its certificate and
   make it again. Its new key is in the vault already, so the copy has it
   too. If it was sent to a provider, send the new one instead.
8. [Make a new backup](#backup), and delete the older ones, the one made after
   step 1 included: they still hold what you have just replaced, and would bring it
   back.

**A certificate that somebody got with your keys stays good until it ends,** and no
new key changes that. Certificates are listed in public. Look your names up in such
a list, [crt.sh](https://crt.sh) for one, and when there is a certificate that is not
yours, have it revoked as Let's Encrypt describes for the owner of a name
([revoking](https://letsencrypt.org/docs/revoking/)).

The copy also holds what was deleted after it was made: keys deleted since
are in it, and need the same care. A certificate that Rootwell got and that you
deleted it cannot have revoked any more. It ends by itself, within three months
of the day it came.

## Show the recovery code again

`key-export` prints the recovery code of the key in the key file, once it has
checked that the key opens the vault. Use it when the written code is lost
but the key file is not, or to check the copy you kept:

```text
# stop rootwelld serve first
rootwelld key-export /private/rootwell-data /private/rootwell-key/instance.key
```

## Lost key file

`key-restore` rebuilds a lost key file from the recovery code:

```text
rootwelld key-restore /private/rootwell-data /private/rootwell-key/instance.key
```

- Stop the service first: it holds the vault, and `key-restore` refuses while
  it runs.
- It asks for the code on the terminal, and checks that the code opens the
  vault in that data directory before writing anything. A code from another
  installation is refused.
- It never replaces an existing key file. The key directory must be `0700`.

After a failed command, do not repeat it blindly: first look at the
directory.

The Docker procedure is in [`CONTAINER-RECOVERY.md`](CONTAINER-RECOVERY.md).
