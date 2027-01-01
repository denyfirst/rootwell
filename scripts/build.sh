#!/bin/bash
#
# Builds every release artifact into a directory.
#
# One copy, called by build-release.yml, reproduce.yml, the maintainer's
# release.ps1 -Compare and CI's reproducibility check. Two copies of a build
# command drift, and when they do, every hash disagrees and the failure is
# indistinguishable from a tampered release. A reproduction check is only
# worth running if a mismatch means something. This is Porch's build script
# with Rootwell's commands (ADR 0094).
#
# The toolchain is not installed here either: the go directive in go.mod names
# the version and Go's own mechanism fetches it. Installing one elsewhere
# gives a different GOROOT, which -trimpath does not reach.
#
# Usage:
#   scripts/build.sh v0.1.0 dist

set -euo pipefail

tag=${1:?usage: build.sh TAG OUTPUT_DIR}
out=${2:?usage: build.sh TAG OUTPUT_DIR}

# Only go.mod and go.sum say which modules are built. A go.work file in the
# checkout, which .gitignore hides from git status, or in any folder above
# it, would otherwise point the build at other copies of them (ADR 0108).
export GOWORK=off

# Nor does this machine's own Go have a say, in the environment or kept by
# `go env -w`. Each of these settings can change the bytes or stop the build:
# the rebuild before a signature would then differ from the runner's for a
# reason that looks like tampering (ADR 0116). The toolchain is the one go.mod
# names, also where the Go on PATH is a newer one.
export GOENV=off GOFLAGS='' GOEXPERIMENT='' GOFIPS140=off
export GOAMD64=v1 GOARM64=v8.0 GOWASM=''
unset GOOS GOARCH GOROOT GODEBUG GO111MODULE GOCACHEPROG
# What arrives is checked, whatever mirror GOPROXY names: go.sum holds the
# modules' hashes, and the public checksum database the toolchain's. These
# settings switch that database off, for everything or for some of it
# (ADR 0122).
export GOSUMDB=sum.golang.org GONOSUMDB='' GOPRIVATE='' GONOPROXY='' GOINSECURE=''
GOTOOLCHAIN="go$(sed -n 's/^go //p' go.mod | tr -d '\r')"
export GOTOOLCHAIN

mkdir -p "$out"

# The pages and the browser engine are assembled here and go into the image
# only, so a release lists nothing the image does not need to carry twice.
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

# The targets. Adding one here adds it to the release and to every
# reproduction of it, which is the point of the file.
#
# The offline tools run wherever somebody holds a certificate. rootwelld keeps
# keys only on Linux, so it is built for the processors a server has, and so is
# rootwell-deliver, which runs beside it on the server itself (ADR 0136).
targets="linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64"
commands="rootwell rootwell-probe"
servers="linux/amd64 linux/arm64"
services="rootwelld rootwell-deliver"

# -trimpath removes the local module path, CGO_ENABLED=0 removes the host C
# toolchain, -buildvcs=false keeps the embedded VCS stamp from varying with
# how the tree was fetched, and -s -w drop the symbol and DWARF tables.
#
# -X .../internal/version.value stamps the tag into every program, so an
# operator holding a binary can ask it which release it is (`--version`)
# after the file has been renamed or packaged. The value comes from the tag
# argument, which every caller passes identically, so two builds of one tag
# still produce identical bytes and a reproduction still compares like with
# like.
#
# Together with the settings above they make the output depend on the source,
# the compiler and the tag and nothing else. Any flag added here has to be
# added for every caller at once, which is now automatic.
stamp="-X github.com/denyfirst/rootwell/internal/version.value=${tag}"

for target in $targets; do
    os="${target%/*}"
    arch="${target#*/}"

    for command in $commands; do
        name="${command}_${tag}_${os}_${arch}"
        [ "$os" = "windows" ] && name="${name}.exe"

        CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
            go build -trimpath -buildvcs=false \
                -ldflags "-s -w ${stamp}" \
                -o "${out}/${name}" "./cmd/${command}"
    done
done

for target in $servers; do
    os="${target%/*}"
    arch="${target#*/}"

    for service in $services; do
        CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
            go build -trimpath -buildvcs=false \
                -ldflags "-s -w ${stamp}" \
                -o "${out}/${service}_${tag}_${os}_${arch}" "./cmd/${service}"
    done
done

# The pages rootwelld serves: the workbench as it is committed, the browser
# engine and the runtime that loads it. The image tool takes from here only
# the files rootwelld serves, by name, so nothing else lying in the folder
# reaches the image (audit RW-05). The engine keeps its symbols, as the
# Dockerfile's does; wasm_exec.js is the toolchain's own and belongs to the Go
# version go.mod names.
mkdir "${work}/assets"
cp -- web/workbench/* "${work}/assets/"
# The engine and its runtime are made here, never taken from the checkout. A
# development build leaves its own copies beside the pages, ignored by git
# (README): a stale engine, and a runtime copied read-only from GOROOT. On
# 2026-11-30 that read-only copy stopped the maintainer's -Compare of
# v0.1.0-rc1, because the copy below could not replace it.
rm -f -- "${work}/assets/rootwell.wasm" "${work}/assets/wasm_exec.js"
CGO_ENABLED=0 GOOS=js GOARCH=wasm \
    go build -trimpath -buildvcs=false \
        -ldflags "${stamp}" \
        -o "${work}/assets/rootwell.wasm" "./cmd/rootwell-browser"
cp -- "$(go env GOROOT)/lib/wasm/wasm_exec.js" "${work}/assets/wasm_exec.js"

# The container image, out of the two Linux programs above, the pages and the
# public roots, and the compose file that starts it by its digest.
#
# Built by internal/ociimage rather than by Docker, because a Docker build
# stamps times and compresses as its version does, and two builds of the same
# files then name two digests. This one writes every byte itself, so the
# image reproduces like the binaries do: the release workflow pushes it, the
# maintainer's -Compare rebuilds it and signs only if it matches, and the
# compose file the signature covers names it by digest, which a registry
# cannot answer with anything else. go run, not a flag on go build: the tool
# builds no release binary, so the release build command stays in one place.
#
# The roots are deploy/ca-certificates.crt, Mozilla's list as it came
# (ADR 0118). The Dockerfile copies the same file.
go run ./internal/ociimage/rootwell-image build -tag "${tag}" -dist "${out}" \
    -assets "${work}/assets" -roots deploy/ca-certificates.crt \
    -compose deploy/docker-compose.yml

# The script that installs and upgrades a server from these files, as it is
# committed. On the signed list like the rest, so the install lines check it
# before root runs it (docs/install.md).
cp -- scripts/install.sh "${out}/install.sh"

ls -la "$out"
