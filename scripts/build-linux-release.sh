#!/usr/bin/env bash
#
# Builds shipped Linux binaries in the glibc 2.28 environment of
# packaging/container/build.Containerfile, so they run on every Linux OS version the Client
# supports, RHEL 8 the oldest. The release workflow and the per-OS test of every pull request call
# this same script, so what a pull request tests is built as what a release ships.
#
# It builds the image for this host's architecture and runs
#     cargo build --release --locked --target <target> <cargo args...>
# in it, with this checkout mounted at /src. The build has a target directory of its own,
# target/glibc-2.28: a build script compiled on the host links the host's glibc and does not run in
# the image, and cargo would take one it finds in the shared target/ as fresh. Every binary the
# arguments name with `--bin` is then checked by scripts/check-glibc-baseline.sh and copied to
# `target/<target>/release/`, where a plain cargo build with that `--target` puts it, and where
# the release packs it from.
#
# The target is this host's own: nothing is cross-compiled. The crates the build downloads stay in
# target/glibc-2.28/cargo-home, so a second build on the same checkout does not fetch them again;
# a release runs on a fresh checkout and fetches every crate.
#
# Usage:
#     scripts/build-linux-release.sh <target> <cargo build args...>
#     scripts/build-linux-release.sh x86_64-unknown-linux-gnu -p classis-agent --bin supervisor
#
# Environment:
#   CONTAINER_ENGINE  the command that builds and runs the image (default: podman). Rootless
#                     podman keeps the files the build writes owned by the caller.
#
# Exit code 0 when the build and the check pass.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
read -ra ENGINE <<<"${CONTAINER_ENGINE:-podman}"

if (($# < 2)); then
  sed -n '/^# Usage:/,/^# Environment:/p' "${BASH_SOURCE[0]}" | sed -e 's/^# \{0,1\}//' -e '$d' >&2
  exit 2
fi
TARGET="$1"
shift

case "$(uname -m)" in
  x86_64) host=x86_64-unknown-linux-gnu ;;
  aarch64) host=aarch64-unknown-linux-gnu ;;
  *) host="$(uname -m)" ;;
esac
if [[ "$TARGET" != "$host" ]]; then
  echo "this host builds $host, not $TARGET: build each target on a host of its own architecture" >&2
  exit 2
fi

# The compiler rust-toolchain.toml pins, and its components, installed into the image.
toolchain=$(sed -nE 's/^channel[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$ROOT/rust-toolchain.toml")
[[ -n "$toolchain" ]] || { echo "rust-toolchain.toml names no channel" >&2; exit 1; }
components=$(sed -nE 's/^components[[:space:]]*=[[:space:]]*\[(.*)\].*/\1/p' "$ROOT/rust-toolchain.toml" \
  | tr -d '" ')
image="localhost/classis-build-glibc-2.28:$toolchain"

echo "==> The build image ($image)"
"${ENGINE[@]}" build --quiet --tag "$image" --build-arg "RUST_TOOLCHAIN=$toolchain" \
  --build-arg "RUST_COMPONENTS=$components" \
  --file "$ROOT/packaging/container/build.Containerfile" "$ROOT/packaging/container" >/dev/null

echo "==> cargo build --release --locked --target $TARGET $*"
mkdir -p "$ROOT/target/glibc-2.28/cargo-home"
# `label=disable`: SELinux would otherwise have the checkout relabelled for this one container.
"${ENGINE[@]}" run --rm --security-opt label=disable \
  -v "$ROOT:/src" \
  -e CARGO_HOME=/src/target/glibc-2.28/cargo-home \
  -e CARGO_TARGET_DIR=/src/target/glibc-2.28 \
  -e CARGO_TERM_COLOR="${CARGO_TERM_COLOR:-auto}" \
  "$image" \
  cargo build --release --locked --target "$TARGET" "$@"

bins=()
while (($#)); do
  if [[ "$1" == "--bin" && $# -ge 2 ]]; then
    bins+=("$2")
    shift
  fi
  shift
done
built="$ROOT/target/glibc-2.28/$TARGET/release"
out="$ROOT/target/$TARGET/release"
mkdir -p "$out"
for bin in "${bins[@]}"; do
  bash "$ROOT/scripts/check-glibc-baseline.sh" "$built/$bin"
  cp "$built/$bin" "$out/$bin"
  echo "$out/$bin"
done
