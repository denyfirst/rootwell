# ADR 0136: A certificate is put in its place on the server

## Status

Accepted on 31 December 2026. This is Phase 3d, the fifth part of
[ADR 0135](0135-certificates-that-renew-themselves.md). It takes the place of the section
"Delivery" in [ADR 0088](0088-keybash-foundation.md), which was written before Rootwell ran in a
container.

## Context

A renewal ends in the vault. A website shows the new certificate only when its files are on the
server and the web server has read them. With certificates of 45 days a person would do that every
month, by hand, for each website.

Rootwell cannot do it from where it is, and that is on purpose. It runs in a container with no
rights, as a user of its own, on a file system it cannot write to. It sees neither `/etc/ssl` nor
the web server. ADR 0088 wanted a rule by which the service may restart named units. In a container
that means to hand it the server's own control socket and the folders with everybody's keys, and
whoever breaks into Rootwell would then own the server.

## Decision

### A small program beside Rootwell

`rootwell-deliver` runs on the server itself, as root, and only for the moment in which it is
needed. Rootwell gives it a certificate with its key, and it does the rest: it looks at them, puts
them in place, has the web server read them, and looks whether the website shows them.

**Rootwell says which certificate, and root says everything else.** Which files may be replaced, for
which names, and which program reads them stands in a file that only root can write. Rootwell
cannot name a path, a program or a command. All it can say is "this certificate, for that place".

They speak through one socket in a folder that is given to Rootwell's container. Nothing else of the
server goes in. The socket is not on the network, and only Rootwell's user reaches the folder.

### What a person does

Once for each website, on the server:

```
sudo /usr/local/sbin/rootwell-deliver add
```

It shows the certificates that nginx, Apache and HAProxy use on this server, and asks which one
Rootwell is to keep up to date. A number and a yes are the whole answer. Nothing in the web server's
settings changes: the same files stay in use, with new content.

Where a website has no certificate yet, it makes the two files with a placeholder in them, and says
which lines go into the settings. For another program it asks for the files and for the program.
Files that are links, as Certbot makes them, are left to who made them.

Where several programs read the same files, as a web server and a mail server may, one place holds up to
six of them. `add` offers to put a further program to a place that is there.

`list` shows the places and what is wrong with one, and says when nothing listens for Rootwell. `repair` then
makes the units for systemd anew and has it listen again.

Then, in Rootwell, on the certificate: "Put it on this server", which needs a fresh code. From then on
each newer one goes there by itself, whether Rootwell renewed it or a person saved it.

### What the program refuses

It takes nothing on trust from Rootwell, for that is the side that is open to browsers:

- a place that root did not make,
- a certificate that is not for every name of that place, that is not valid today, or whose key is
  another one,
- one that was issued before the one that is there: a Rootwell brought back from an old copy must not
  put an old certificate over a new one. When each was issued counts, and not when it ends, or nobody
  could go from a certificate of a year to one of 45 days. One that is over, or that a server made for
  itself, holds nothing back,
- any certificate where something lies that Rootwell did not put there. With each request Rootwell names
  what it may have put there before. Only when a person has it put there, whatever is there is replaced,
- certificates that do not sign each other in the order they came,
- files that are links, or in a folder where somebody else than root can write.

It writes the certificate and the key itself, from what it read, and never the bytes it was sent.
Owner, group, rights and access list of the files stay as they were.

### Putting it in place

1. The new files are written beside the old ones, under names no program reads, and are on the disk
   before anything changes.
2. The files that are there are kept, under names of their own, until the program has taken the new ones.
   After that they stay as "previous".
3. The new ones take their place, the key first and then the certificate.
4. The program reads them: a reload, or a restart where it knows no reload. Further programs of the place
   follow once the first has taken them. Where one of these does not, the files stay, and a person is told.
5. The helper asks the website on this server for its certificate and compares. It trusts nobody while it
   asks, so it refuses every certificate, and the visit ends before anything is said. The log of the web
   server may name such visits: they come from the server itself, and end with "bad certificate".

A program that knows only a restart is restarted for a new certificate, and never again for the same
one: each restart takes it away from who uses it.

**A program in a container gets the signal `HUP` from the helper itself,** sent to its first process. Docker
offers `docker kill --signal=HUP` for this. But Docker takes any `docker kill` for a person's wish to stop the
container, and does not start it again when the server starts (tried with Docker 29.1). So Docker is asked for
the process, the process is held, and Docker is asked once more whether it is still that one before the signal
goes. One that has ended is started with `docker restart`.

**A look at a website in a container** goes to the port the server shows it on. Docker sends it on to the
container, and only then systemd compares the address with those the helper may reach (tried with Docker 26.1 and
systemd 257). So the place's file also names the networks the container is in, as Docker says them when the place is
made, and the helper may reach these besides. A container made anew may be in another network. The website is then
"not seen", Rootwell names `repair`, and that asks Docker again.

**The files before come back** when the web server does not take the new ones, or when it answered
before and no longer does. So a certificate that is wrong for the web server does not take the website down.

They also come back when the website shows the new certificate without those that lead to its root.
Apache can be told of another file for these (`SSLCertificateChainFile`), and then sends the old ones
with the new certificate: a browser may cope, and many programs refuse the website. Only where the one
before is no longer valid, or was not shown, does the new one stay, and is told of. A program that showed
its certificate alone before never sends them, and is no worse with the new one. `add` leaves a website with
such a file out, and says how to have all of it in one.

**A server that is switched off between the two files** would have a key that is not the
certificate's, and its web server would not start. So the program also runs once at each start of the
server, before any web server, and finishes what was begun or takes it back. A new certificate that no program
was seen to take goes back then, as long as the one before is valid: the web server would start with one
that may be wrong for it, and nobody would look. Rootwell had no answer, and hands it over again.

### When it counts as done

A certificate counts as installed (ADR 0135) once the website on this server shows it. Files that are
in place are not enough: the web server may read others. Where nothing can be seen, as with a mail
server, the program says so when the place is made, and then the program's own word counts: it read
the files and did not complain.

### When it does not work

- **It tries again** after five minutes, an hour, two hours, and so on up to a day. What the web server
  refused is tried once a day, for each try has it read all of its settings.
- **It does not try again by itself** when the program did not start with the new certificate, no
  longer answered, or showed it without those that lead to its root, or when a further program at the place did
  not take it. Another try would trouble the
  website once more. A person says "again", or a newer certificate comes.
- **The reminders of the old certificate go on,** and say why the new one is not in place. This also
  holds for a certificate a person saved, which nobody would be reminded of otherwise.
- **Once a day Rootwell looks whether its certificate is still there.** When somebody put another one
  there, it says so on its page and leaves it alone: they may have had a reason. A newer certificate does not
  go there either, until a person has it put there again.
- **When the helper ends without an answer,** Rootwell says that, and names the line that shows its log.
- **After a restore** nothing is put anywhere until a person says "Go on".

### The program's own rights

The helper is root, for it changes root's files. What it may do is still kept small. Systemd starts it
for one request, with nothing of the server writable but the folders of its places, no way out but
to the website on this server and the networks of its container, and few of root's powers: those over the
owner and the rights of files, and, only where a place has a container, the one to signal another user's process. It keeps nothing, opens no port, and reads at
most one small request. The one way it has to other programs is to ask systemd or Docker for a reload
or a restart, and it asks for the one that stands in the place's file.

It holds nothing that opens the vault, asks an authority or shows a page. It is one file from the image of
the release, whose signature covers it. `install.sh` puts it on the server. Its version is always
Rootwell's.

## What somebody gains who takes

| What | With it | Without |
|---|---|---|
| Rootwell itself | may put a certificate it has, for the names root allowed, into those files, and have that program read them | no other file, no other name, no command |
| the socket's folder | the same | that folder is for Rootwell's user and root alone |
| the server | everything, as before | |

The key of a website lay on its server before Rootwell did, and lies there now. "Previous" holds one
older key beside it, with the same rights.

## What it does not do

- Put a certificate on another server. That needs a way to them, and is not decided.
- Change the settings of a web server.
- Write formats for Windows or Java (PFX, JKS).
- Show in advance that a program will take a certificate. It asks the program, and goes back if not.
- See that a container reads single files that were given to it by themselves: Docker shows it the old
  one then. A folder works. The look at the website finds this, and Rootwell says so.

## Alternatives rejected

- **Give the container what it needs:** `/etc/ssl` and the server's control socket. That is root,
  held by the process that talks to browsers.
- **A folder where Rootwell leaves the files, and something that picks them up.** The key would lie in
  a second place, a program running as root would work in a folder of somebody else, and Rootwell
  would not hear what came of it.
- **The web server reads Rootwell's folder.** Its settings would have to change, for every program in
  another way, it would still have to be told, and a stop of Rootwell in the wrong moment would be a
  stop of the website.
- **A command to run after each renewal,** as Certbot has it. What stands on a page or in a vault would
  run as root. Root can name a unit or a container, and that covers what people have.
- **A shell script as the helper.** It would read a private key and what another process sent, as root.
  This is a program with the same readers for certificates and keys that Rootwell has.
- **SSH to this server or others.** It needs a login that can do more than this.
- **Take back a certificate that the website does not show.** The one before it is not shown from
  these files either, so nothing would be won, and the new one is the better one to have there.

## What was tried

On Debian 13 with systemd 257, with nginx, Apache and HAProxy from Debian, in a throwaway machine on
31 December 2026. The side of Rootwell was a container as its own is: another user, nothing writable, no
rights, no network.

- `add` found the certificates of all three by itself. A new one was shown by the website 0.2 to 0.7
  seconds after it was handed over. Owner, group and rights stayed.
- With settings nginx could not read, with nginx stopped, with a full disk, with a certificate a program
  did not start with, and with two requests at once, the website went on or came back, with a
  certificate and its own key.
- The machine was switched off ten times in the middle, at seven different steps. It started each time
  with a certificate and its own key, and nginx with it.
- Apache with a second file for the certificates that lead to the root: the one before was back within a
  second. This was found here, and is why the look compares all that the website sends. A program that
  sends only its certificate, now as before, kept the new one.
- nginx in a container of its own, told by Docker.
- The service could not reach an address that is not one of its places.
- 213 connections to nginx and HAProxy while twelve certificates changed there: every one was answered.

On 1 January 2027 again, after what fresh readers found, with Docker 26.1 from Debian beside it:

- One pair of files that nginx and Apache both read: both were told. With broken settings in the second one the
  files stayed, a person was told, and the next certificate reached both.
- An older certificate was refused, and one that somebody else put there was left alone.
- nginx in three containers: as root, as another user with none of root's powers, and published on one
  address of the server alone. Each showed the new certificate within a second. The third was not seen at first,
  which is why a place names the networks of its container. They came back after Docker and the server were
  started again.
- Ten more times the machine was switched off in the middle. Each time there was a certificate with its
  own key, and the next one was shown.
- No key was in the journal, and nobody but root could open the lock.

It was not tried with other versions of systemd, with containers that are not Docker's, with other systems than
Debian, where SELinux may have its own rules, or with a program that reads its files over a network.

## How it gets onto the server

`install.sh` brings it since the sixth part, and a person does nothing for it.

**It comes out of the image,** and is no further file to download and check. The image is named by its digest in
the compose file, which the signed list covers, so the program is the one of that release. `install.sh`
makes a container of it that never runs and has no network, copies the one file out, and removes the
container. What comes out has to be a file and no link. The release offers the program by itself too, for
those who look at what they run as root.

**It is swapped together with the compose file,** in an upgrade and on the way back, and before Rootwell
starts, for the two speak one version. It is written beside the one before first. When it cannot be taken
out or there is no room for it, nothing of Rootwell's is changed and the release that runs goes on.
Going back to `v0.1.0`, which knows nothing of it, leaves it there unused.

**Its folder is made before Rootwell starts.** Docker makes a folder that is missing by itself, and then
everybody on the server may enter it. Whoever can enter it could hand over a certificate in
Rootwell's name. `install.sh` makes it root's, with Rootwell's group and nobody else in it, and sets
that right at each run. Where somebody runs the image without `install.sh`, `rootwell-deliver add`
refuses a folder that others may enter, and says what to do.

**Nothing listens until a person adds a place.** The units for systemd are made with the first place and
go with the last.

**Another folder is refused.** The program knows one, so an override that mounts something else there
would look as if it worked. `install.sh` holds Compose to that one for the service and to none for the
maintenance commands. The release's own compose file gives it read-only.

**Removing Rootwell** begins with `rootwell-deliver remove` for each place, which the lines in
`docs/install.md` do. The websites keep their files.

## The work

The fifth part of ADR 0135 brought the program, the way the two speak, and the side in Rootwell that
decides when. `install.sh`, the image and the pages followed with the sixth, so that nothing of it could
be reached before.
