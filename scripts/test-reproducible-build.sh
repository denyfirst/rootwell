#!/usr/bin/env bash
set -euo pipefail

# Development proof only: never publishes, signs, tags or reads an instance.
# Runs the release's own build script (scripts/build.sh, ADR 0094) twice on
# committed source, in different directories with independent caches, and
# requires every artifact — binaries, image and compose file — to match. A
# second copy of the build command here would be a second answer to what a
# release hashes to, so there is none: CI refuses one. The second build has the
# Go settings a maintainer's machine might carry (ADR 0116).
if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ||
      -z "${RUNNER_TEMP:-}" || ! -d "$RUNNER_TEMP" ]]; then
  echo "An isolated Linux amd64 runner with RUNNER_TEMP is required" >&2
  exit 1
fi
repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"
git diff --quiet
git diff --cached --quiet
commit="$(git rev-parse --verify HEAD)"
if [[ ! "$commit" =~ ^[0-9a-f]{40}$ ]]; then
  echo "An exact committed source revision is required" >&2
  exit 1
fi

proof_root="$(mktemp -d "${RUNNER_TEMP}/rootwell-build-proof-XXXXXXXX")"
if [[ "$proof_root" != "${RUNNER_TEMP}/rootwell-build-proof-"* ]]; then
  echo "Unexpected proof directory" >&2
  exit 1
fi
cleanup() { rm -rf -- "$proof_root"; }
trap cleanup EXIT

# Resolve the pinned auto-downloaded toolchain before disabling network/toolchain
# downloads. Neither source archive may consult the operator's Go workspace.
toolchain_root="$(go env GOROOT)"
go_tool="${toolchain_root}/bin/go"
expected_go="$(sed -n 's/^go //p' go.mod)"
if [[ "$("$go_tool" env GOVERSION)" != "go${expected_go}" ]]; then
  echo "Reproducibility requires the exact go.mod toolchain" >&2
  exit 1
fi
module_cache="$(go env GOMODCACHE)"
# The image tool is the one build step go run compiles; fetch its modules now.
go mod download
git archive --format=tar "$commit" > "$proof_root/source.tar"
for run in first second; do
  mkdir -p "$proof_root/$run/source" "$proof_root/$run/output" "$proof_root/$run/cache"
  tar -xf "$proof_root/source.tar" -C "$proof_root/$run/source"
  if [[ "$run" == second ]]; then
    # The second build runs in a checkout as a maintainer's looks, where
    # release.ps1 -Compare builds: the README's development build leaves a
    # stale rootwell.wasm and a read-only wasm_exec.js in web/workbench, both
    # ignored by git. The release must build regardless and take neither, so
    # its bytes still match the clean first build.
    printf 'a stale development build\n' > "$proof_root/$run/source/web/workbench/rootwell.wasm"
    printf '// a stale runtime\n' > "$proof_root/$run/source/web/workbench/wasm_exec.js"
    chmod 0444 "$proof_root/$run/source/web/workbench/wasm_exec.js"
  fi
  (
    cd "$proof_root/$run/source"
    export PATH="${toolchain_root}/bin:${PATH}"
    export GOTOOLCHAIN=local GOROOT="$toolchain_root" GOENV=off GOWORK=off
    export GOPROXY=off GOSUMDB=off GOFLAGS=
    export GOCACHE="$proof_root/$run/cache" GOMODCACHE="$module_cache"
    "$go_tool" mod verify
    if [[ "$run" == second ]]; then
      # Each of these changes the bytes, or breaks the build, if let through.
      # Go 1.21.0 stands for any Go but go.mod's.
      mkdir -p "$proof_root/config/go"
      printf 'GOARM64=v9.0\nGOFIPS140=latest\n' > "$proof_root/config/go/env"
      unset GOENV
      export XDG_CONFIG_HOME="$proof_root/config" GOAMD64=v3 GOARM64=v9.0 GOFIPS140=latest
      export GOEXPERIMENT=cgocheck2 GOTOOLCHAIN=go1.21.0 CGO_ENABLED=1 GOFLAGS=-gcflags=-l GOOS=plan9
    fi
    bash scripts/build.sh v0.0.0-ci ../output > /dev/null
  )
done

compare_outputs() {
  local name
  if [[ "$(cd "$proof_root/first/output" && ls -A)" != "$(cd "$proof_root/second/output" && ls -A)" ]]; then
    echo "Independent builds made different sets of files" >&2
    return 1
  fi
  for name in $(cd "$proof_root/first/output" && ls -A); do
    if ! cmp -s -- "$proof_root/first/output/$name" "$proof_root/second/output/$name"; then
      echo "Independent build outputs differ: $name" >&2
      return 1
    fi
  done
}
compare_outputs

# Every artifact a release carries is there: the two offline tools for five
# platforms, rootwelld and rootwell-deliver for two, the image, its compose file
# and install.sh.
count="$(cd "$proof_root/first/output" && ls -A | wc -l)"
if [[ "$count" != 17 ]]; then
  echo "The build made ${count} artifacts, not the release's 17" >&2
  exit 1
fi

# Exercise the actual comparison in both directions without disabling it or
# changing product source/KDFs: a modified output and a missing output must fail.
image="rootwell-image_v0.0.0-ci.tar"
cp "$proof_root/second/output/$image" "$proof_root/second/original"
printf '\000' >> "$proof_root/second/output/$image"
if compare_outputs >/dev/null 2>&1; then
  echo "Changed-output sabotage escaped comparison" >&2
  exit 1
fi
mv "$proof_root/second/original" "$proof_root/second/output/$image"
mv "$proof_root/second/output/rootwelld_v0.0.0-ci_linux_amd64" "$proof_root/second/original-daemon"
if compare_outputs >/dev/null 2>&1; then
  echo "Missing-output sabotage escaped comparison" >&2
  exit 1
fi
mv "$proof_root/second/original-daemon" "$proof_root/second/output/rootwelld_v0.0.0-ci_linux_amd64"
compare_outputs
(
  cd "$proof_root/first/output"
  sha256sum -- *
)
# The install lines of docs/install.md, run on this build as an operator
# pastes them: a good release reaches root with exactly its checked files,
# and every wrong one stops before root is handed anything.
sh scripts/install-lines-test.sh "$proof_root/first/output"
echo "Two builds by scripts/build.sh match for committed source ${commit}. No release was published."
