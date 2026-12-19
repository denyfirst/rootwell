# ADR 0110: The image file needs Docker's containerd store

## Status

Accepted on 19 December 2026. Found while ADR 0109 was tested with a
real Docker. It amends the way without a registry of
[ADR 0094](0094-releases-the-porch-way.md).

## Context

A release carries its image twice: at `ghcr.io`, and as a file for a server
that should not reach a registry. The compose file names the image by the
digest of its index, which covers both processors.

Docker keeps images in one of two stores. On a new installation, Docker 25,
26, 27 and 28 use the older one, and Docker 29 uses containerd's. Debian 13's
own Docker is 26.1.5. On the older store `docker load` stops on the release's
file, because it has no `manifest.json` in Docker's own format. `install.sh`
took Docker 25 and later, and `docs/install.md` names Debian 13, so there the
way without a registry ended in an error of Docker's. Nothing of Rootwell's
was changed, and nothing said how to go on.

The way with a registry works on both stores: the older one remembers the
digest an image was pulled by.

The containerd store showed a second fault. After an upgrade, `install.sh`
removed the images no container used with `docker image prune -a`. On Docker
25 and 26 with that store, this also removes the image of a running
container. Rootwell ran on, and the next `docker compose up` did not start
it: there was no image, and no registry to ask. Docker 27, 28 and 29 keep it.

## Decision

- **The image file needs the containerd store.** With it, Docker 25 to 29
  load the file, find the image by the compose file's digest and make a
  container from it.
- **`install.sh` asks first.** Given an image file, it asks Docker which
  store it uses and refuses the older one before any change. Where Docker is
  missing on Debian 13, it looks for the setting in
  `/etc/docker/daemon.json` before it installs anything. After it installed
  Docker anywhere, it asks Docker again.
- **The setting is the person's step.** `docs/install.md` has it, with what
  it does: Docker no longer shows or starts the images and containers it
  had. The container of a Rootwell that runs there is taken down first.
  Otherwise Docker would start the older release again, on a vault a newer
  one has opened, on the day the setting is taken out.
- **`install.sh` decides itself which images go.** It asks Docker which image
  each container uses, running or not, and removes only Rootwell's other
  ones, one by one. When Docker does not answer, or its answer does not hold
  the image just started, none is removed.
- **A missing image comes back.** Run again with the release a server runs,
  `install.sh` loads or pulls that release's image if Docker has it no more,
  before it stops anything.

## Rejected alternatives

- **Add Docker's own `manifest.json` to the file.** The older store then
  loads it, and still does not find the image by the index's digest. It has
  that digest only from a pull, and Docker refuses to give it by hand.
- **Name the image in the compose file by what the older store knows**, its
  configuration's digest or a tag. The first differs for each processor, so
  `install.sh` would have to rewrite the signed compose file on the server.
  The second can be moved to another image.
- **Let `install.sh` write the setting.** It belongs to Docker and hides
  everything else the server runs in it. `install.sh` changes nothing of
  Docker's today.
- **Take Docker 29 and later only.** Debian 13 would be left out, and the way
  with a registry works there.

## Verified by

- `scripts/test-install-script.sh`: an image file on the older store, on
  Debian 13 before its Docker is installed, with the setting on and off, and
  on a system whose Docker turns out to use the older store; the registry on
  that store; an upgrade beside images another container uses and nothing
  uses; an image that is gone. Its stand-in Docker removes the image in use
  on `docker image prune`, as Docker 25 and 26 do. Eleven deliberate
  breakages of `install.sh` each fail it, and so does the script before.
- On 19 December 2026, on Docker 25.0.5, 26.1.5 (Debian's), 27.5.1, 28.5.2
  and 29.10.2: which store each uses, which loads the file, and the removal
  of images by `install.sh`'s own function. A volume Docker 28 made kept the
  older store under Docker 29.
- The same day, in throwaway Debian 13 containers with Debian's own Docker:
  - the `v0.1.0-rc6` image from `ghcr.io` on the older store, installed and
    running; the image file refused there with nothing changed;
  - the documented lines as they are, then an upgrade from the image file,
    the same release again, and again after its image was removed;
  - a new server: refused before Docker was installed, then, with the
    setting, Docker and Rootwell installed in one go, and upgraded.
