#!/usr/bin/env bash
#
# The release Linux Client on one Linux OS version of the support matrix, installed the way an
# operator installs it: the `install.sh` one-liner `classis-server-cli enrol-command` prints, run
# as root in a container of that OS that boots systemd. The test passes when the Client runs as the
# `classis` systemd service and `classis-server-cli agent list` shows its Agent as healthy.
#
# What runs where, all on the host's network, so the container reaches the Server at 127.0.0.1:
#
#   this host        a debug Server, which trusts the throwaway Package Root the archive is signed
#                    with (CLASSIS_DEBUG_PACKAGE_ROOT), with the archive in a Package Repository
#   container nginx  the reverse proxy in front of it, which terminates TLS 1.3 with a certificate
#                    `classisctl pki init` made for 127.0.0.1
#   container <os>   the OS under test, booted with systemd, the server CA added to its own trust
#                    store as an operator adds it; curl and the Client both trust the CA from there
#
# Only the Client archive is the release build under test. The Server, `classis-server-cli`,
# `classisctl` and the signer are debug tools of this checkout.
#
# Usage:
#     scripts/test-linux-os.sh <os> <client-archive> <tools-dir>
#     scripts/test-linux-os.sh --list
#
#   <os>              a row of OS_IMAGES below, such as rhel8 or debian12
#   <client-archive>  the release `supervisor_<version>_linux_<arch>.tar.gz` for this host's arch
#   <tools-dir>       holds the debug `server`, `classis-server-cli` and `classisctl`, and the
#                     `test_package_signer` example of classis-core (`--features test-support`)
#
# Environment:
#   CONTAINER_ENGINE  the command that runs the containers (default: podman; CI: "sudo podman").
#                     It must run a systemd container with `--systemd=always`.
#   TEST_PORT_BASE    the first of three loopback ports this test listens on (default: 14320)
#
# Needs bash, coreutils, curl, jq and the container engine. Exit code 0 when the Agent is healthy,
# 1 otherwise; on a failure the Server's, the proxy's and the Client's logs are printed.

set -euo pipefail

# The OS versions of the support matrix, each the image it is tested on and the family that
# decides how the image is prepared. Images are pinned by the digest of their multi-arch index.
# RHEL and SLES ship images that boot systemd (ubi-init, bci-init); Debian and Ubuntu do not, and
# get systemd installed, as every real host of theirs already has it.
OS_IMAGES=(
  "rhel8       rhel    registry.access.redhat.com/ubi8/ubi-init:latest@sha256:0dbb1042947775eacd17b3179bfc80f56305435f875680b975d02d80b8c62be9"
  "rhel9       rhel    registry.access.redhat.com/ubi9/ubi-init:latest@sha256:f2fb043d31bc948a9f11f2730ea2fcf399cbf124c283972d7b393fefb204644e"
  "rhel10      rhel    registry.access.redhat.com/ubi10/ubi-init:latest@sha256:db1ae210ea0bc0a5f54064c294df84056b1a54abbe5afd9bc6fd85a9fb08cee7"
  "debian12    debian  docker.io/library/debian:12@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75"
  "debian13    debian  docker.io/library/debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2"
  "sles15.7    sles    registry.suse.com/bci/bci-init:15.7@sha256:ab9030527a6ad66a8de2aee64190374bd7c392582cffad07c19c1e0f00c06289"
  "sles16      sles    registry.suse.com/bci/bci-init:16.0@sha256:4ff72f3885b9073a9216ce3b2a0d0254a45de721bb6813c1c36376ba3a533575"
  "ubuntu24.04 debian  docker.io/library/ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18"
  "ubuntu26.04 debian  docker.io/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd"
)
PROXY_IMAGE="docker.io/library/nginx:1.29@sha256:1881968aff6f7cdcc4b888c00a11f4ce241ad7ec957e0cb4a9e19e93a3ff87ea"

# How long the Agent has to show as healthy once the install command returned.
HEALTHY_WITHIN_SECS=90

usage() {
  sed -n '/^# Usage:/,/^# Needs/p' "${BASH_SOURCE[0]}" | sed -e 's/^# \{0,1\}//' -e '$d' >&2
}

if [[ "${1:-}" == "--list" ]]; then
  for row in "${OS_IMAGES[@]}"; do
    read -r os _ <<<"$row"
    echo "$os"
  done
  exit 0
fi
if (($# != 3)); then
  usage
  exit 2
fi

[[ -f "$2" ]] || { echo "no Client archive at $2" >&2; exit 2; }
[[ -d "$3" ]] || { echo "no tools directory at $3" >&2; exit 2; }
OS="$1"
ARCHIVE="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
TOOLS="$(cd "$3" && pwd)"
read -ra ENGINE <<<"${CONTAINER_ENGINE:-podman}"
PORT_BASE="${TEST_PORT_BASE:-14320}"
AGENT_PORT=$PORT_BASE
REST_PORT=$((PORT_BASE + 1))
TLS_PORT=$((PORT_BASE + 2))
PUBLIC_URL="https://127.0.0.1:$TLS_PORT"

FAMILY=""
IMAGE=""
for row in "${OS_IMAGES[@]}"; do
  read -r name family image <<<"$row"
  if [[ "$name" == "$OS" ]]; then
    FAMILY=$family
    IMAGE=$image
  fi
done
[[ -n "$IMAGE" ]] || { echo "unknown OS $OS; one of: $("$0" --list | tr '\n' ' ')" >&2; exit 2; }
for tool in server classis-server-cli classisctl test_package_signer; do
  [[ -x "$TOOLS/$tool" ]] || { echo "no $tool in $TOOLS" >&2; exit 2; }
done

step() { printf '\n==> %s\n' "$*"; }
fail() { echo "FAILED on $OS: $*" >&2; exit 1; }

WORK="$(mktemp -d)"
OS_CONTAINER="classis-os-test-$OS-$$"
PROXY_CONTAINER="classis-os-test-proxy-$$"
OS_TAG="localhost/classis-os-test:$OS"
SERVER_PID=""
PASSED=""

cleanup() {
  if [[ -z "$PASSED" ]]; then
    echo >&2
    echo "---- Server log ----" >&2
    cat "$WORK/server.log" >&2 2>/dev/null || true
    echo "---- proxy log ----" >&2
    "${ENGINE[@]}" logs "$PROXY_CONTAINER" >&2 2>/dev/null || true
    echo "---- the classis service on $OS ----" >&2
    "${ENGINE[@]}" exec "$OS_CONTAINER" systemctl status --no-pager classis >&2 2>/dev/null || true
    "${ENGINE[@]}" exec "$OS_CONTAINER" journalctl --no-pager -u classis >&2 2>/dev/null || true
  fi
  "${ENGINE[@]}" rm -f -t 0 "$OS_CONTAINER" "$PROXY_CONTAINER" >/dev/null 2>&1 || true
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# ---- The OS image. A failure here is the network or a mirror, not the Client. ----

step "Prepare the $OS image ($IMAGE)"
case "$FAMILY" in
  rhel)
    prepare='dnf -y --setopt=retries=10 install sudo tar shadow-utils && dnf clean all'
    ;;
  sles)
    # zypper has no retry option of its own, as dnf and apt-get have: the whole install is tried
    # up to five times.
    # shellcheck disable=SC2016 # `$try` is the image's shell's, expanded in the RUN, not here
    prepare='for try in 1 2 3 4 5; do \
        zypper --non-interactive install --no-recommends sudo curl tar shadow ca-certificates && break; \
        [ "$try" = 5 ] && exit 1; sleep 10; \
      done && zypper clean --all'
    ;;
  debian)
    prepare='export DEBIAN_FRONTEND=noninteractive \
      && apt-get -o Acquire::Retries=10 update \
      && apt-get -o Acquire::Retries=10 install -y --no-install-recommends \
         systemd systemd-sysv dbus curl ca-certificates sudo tar passwd \
      && rm -rf /var/lib/apt/lists/*'
    ;;
esac
printf 'FROM %s\nRUN %s\nCMD ["/sbin/init"]\n' "$IMAGE" "$prepare" >"$WORK/Containerfile"
"${ENGINE[@]}" build --quiet --tag "$OS_TAG" --file "$WORK/Containerfile" "$WORK" >/dev/null \
  || fail "the $OS image could not be prepared — the package mirror, not the Client"
"${ENGINE[@]}" pull --quiet "$PROXY_IMAGE" >/dev/null \
  || fail "the proxy image could not be pulled — the registry, not the Client"

# ---- The Server, its Package Repository, and the proxy. ----

step "Sign the Client archive with a throwaway Package Root"
version=$("$TOOLS/server" --version | awk '{print $NF}')
version=${version%%+*}
arch=$(uname -m)
case "$arch" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) fail "no Client build for $arch" ;;
esac
mkdir -p "$WORK/release"
# Named for the Package the Server serves on `/v1/install/linux/<arch>`: its own version.
cp "$ARCHIVE" "$WORK/release/supervisor_${version}_linux_${arch}.tar.gz"
"$TOOLS/test_package_signer" "$WORK/release"
export CLASSIS_DEBUG_PACKAGE_ROOT="$WORK/release/package-root.der"
"$TOOLS/classisctl" package repository --out "$WORK/repository" \
  --package "supervisor@$version=$WORK/release"

step "Make the TLS certificate for $PUBLIC_URL"
"$TOOLS/classisctl" pki init --server-dir "$WORK/tls" --offline-dir "$WORK/offline" \
  --product "Classis OS Test" --name 127.0.0.1 >/dev/null
# The proxy's account reads the key through the bind mount.
chmod 0644 "$WORK/tls/server-key.pem"

step "Start the Server"
cat >"$WORK/server.toml" <<EOF
listen = "127.0.0.1:$AGENT_PORT"
data_dir = "$WORK/data"
admin_socket = "$WORK/admin.sock"
public_url = "$PUBLIC_URL"

[rest]
listen = "127.0.0.1:$REST_PORT"

[packages.repository]
path = "$WORK/repository"
EOF
"$TOOLS/server" --config "$WORK/server.toml" >"$WORK/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 60); do
  curl -fsS "http://127.0.0.1:$AGENT_PORT/v1/install.sh" >/dev/null 2>&1 && [[ -S "$WORK/admin.sock" ]] && break
  kill -0 "$SERVER_PID" 2>/dev/null || fail "the Server exited"
  sleep 1
done
curl -fsS "http://127.0.0.1:$AGENT_PORT/v1/install.sh" >/dev/null && [[ -S "$WORK/admin.sock" ]] \
  || fail "the Server did not start"

step "Start the TLS proxy on $PUBLIC_URL"
cat >"$WORK/nginx.conf" <<EOF
events {}
http {
  map \$http_upgrade \$connection_upgrade {
    default upgrade;
    ''      close;
  }
  server {
    listen 127.0.0.1:$TLS_PORT ssl;
    ssl_certificate     /tls/server.pem;
    ssl_certificate_key /tls/server-key.pem;
    ssl_protocols       TLSv1.3;
    location / {
      proxy_pass http://127.0.0.1:$AGENT_PORT;
      proxy_http_version 1.1;
      proxy_set_header Host \$host;
      proxy_set_header Upgrade \$http_upgrade;
      proxy_set_header Connection \$connection_upgrade;
      proxy_set_header X-Forwarded-For \$remote_addr;
      proxy_read_timeout 1h;
    }
  }
}
EOF
# `label=disable` on both containers: SELinux would otherwise have each mounted file relabelled.
"${ENGINE[@]}" run -d --name "$PROXY_CONTAINER" --network host --security-opt label=disable \
  -v "$WORK/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$WORK/tls:/tls:ro" \
  "$PROXY_IMAGE" >/dev/null
for _ in $(seq 1 30); do
  curl -fsS --cacert "$WORK/offline/server-ca.pem" "$PUBLIC_URL/v1/install.sh" >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS --cacert "$WORK/offline/server-ca.pem" "$PUBLIC_URL/v1/install.sh" >/dev/null \
  || fail "the proxy does not reach the Server"

step "Create the Space and print the install command"
cli() { "$TOOLS/classis-server-cli" --socket "$WORK/admin.sock" "$@"; }
cli space create lab >/dev/null
install_command=$(cli enrol-command --space lab --os linux)
echo "$install_command" | sed -E 's/cle1_[A-Za-z0-9_-]+/<key>/'

# ---- The OS under test. ----

step "Boot $OS with systemd"
"${ENGINE[@]}" run -d --name "$OS_CONTAINER" --network host --systemd=always \
  --security-opt label=disable \
  -v "$WORK/offline/server-ca.pem:/tmp/classis-test-ca.pem:ro" \
  "$OS_TAG" >/dev/null
in_os() { "${ENGINE[@]}" exec "$OS_CONTAINER" "$@"; }
# Polled: RHEL 8's systemd 239 has no `is-system-running --wait`.
state=""
for _ in $(seq 1 120); do
  state=$(in_os systemctl is-system-running 2>/dev/null || true)
  case "$state" in
    running | degraded) break ;;
  esac
  sleep 1
done
case "$state" in
  running | degraded) echo "systemd: $state" ;;
  *) fail "systemd did not boot: $state" ;;
esac
in_os sh -c 'grep -h "^PRETTY_NAME=" /etc/os-release; ldd --version | head -n 1'

step "Trust the server CA in the $OS trust store"
case "$FAMILY" in
  rhel) trust='cp /tmp/classis-test-ca.pem /etc/pki/ca-trust/source/anchors/classis-test-ca.pem && update-ca-trust' ;;
  sles) trust='cp /tmp/classis-test-ca.pem /etc/pki/trust/anchors/classis-test-ca.pem && update-ca-certificates' ;;
  debian) trust='cp /tmp/classis-test-ca.pem /usr/local/share/ca-certificates/classis-test-ca.crt && update-ca-certificates' ;;
esac
in_os sh -c "$trust" >/dev/null

step "Run the install command on $OS"
in_os sh -c "$install_command" || fail "the install command failed"

step "The classis service runs"
# Polled: `enrol` starts the service, which may still be activating when it returns.
for _ in $(seq 1 30); do
  in_os systemctl is-active --quiet classis && break
  sleep 1
done
in_os systemctl is-active classis || fail "the classis service is not active"
in_os /usr/bin/classis --version

step "classis-server-cli agent list shows the Agent as healthy"
deadline=$((SECONDS + HEALTHY_WITHIN_SECS))
while :; do
  if cli agent list --json | jq -e 'any(.. | objects | select(has("healthy")); .connected and .healthy)' >/dev/null; then
    break
  fi
  ((SECONDS < deadline)) || { cli agent list; fail "no healthy Agent within ${HEALTHY_WITHIN_SECS}s"; }
  sleep 2
done
cli agent list

PASSED=yes
echo
echo "PASSED on $OS: the release Client installs, runs under systemd and is healthy."
