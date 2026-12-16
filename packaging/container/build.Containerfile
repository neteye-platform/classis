# The environment the Linux Client and `classisctl` are built in: AlmaLinux 8, a rebuild of
# RHEL 8, whose glibc 2.28 is the oldest of the Linux OS versions the Client supports. A binary
# links against the glibc symbol versions of the system it is built on and loads on that glibc and
# every later one, so a build here runs on RHEL 8 and on every newer Linux of the support matrix.
# The C that `aws-lc-sys`, `libz-sys` and `libgit2-sys` compile is compiled here too, by this
# system's gcc against its headers.
#
# scripts/build-linux-release.sh builds this image and runs `cargo build` in it, for the release
# and for the per-OS test of every pull request alike. It is built natively on each architecture
# (`amd64`, `arm64`); nothing is cross-compiled.
#
# The tag is named for the reader and the digest is what is pulled; a new digest arrives by a
# reviewed commit.
FROM docker.io/library/almalinux:8@sha256:768bedc30fe0a536adb0a65d2eddb7caad364e514fbddd0ae9e026975f590342

# A failed command in a pipe fails its RUN.
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# What the build scripts of the dependency graph call: a C compiler and cmake for `aws-lc-sys`,
# perl for the C builds that configure with it. Not pinned to versions: AlmaLinux 8 updates its
# repositories, so a pinned version can disappear, and a release build would then fail. The
# glibc baseline does not depend on them: the base image is pinned by digest, an update of glibc
# in AlmaLinux 8 keeps symbol version 2.28, and scripts/check-glibc-baseline.sh checks every
# binary the build makes.
# hadolint ignore=DL3041
RUN dnf -y --setopt=retries=10 --setopt=install_weak_deps=False install \
      gcc gcc-c++ make cmake perl-interpreter \
    && dnf clean all

# rustup, at an exact version, checked against the SHA-256 that version publishes. The toolchain
# and its components are the ones rust-toolchain.toml pins, passed in by the build script, so the
# image and the workspace cannot name different compilers, and a build downloads none of them.
ARG RUSTUP_VERSION=1.29.3
ARG RUST_TOOLCHAIN
ARG RUST_COMPONENTS
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:/usr/bin:/bin
RUN set -eu; \
    test -n "${RUST_TOOLCHAIN}"; \
    case "$(uname -m)" in \
      x86_64) triple=x86_64-unknown-linux-gnu; sha=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55 ;; \
      aarch64) triple=aarch64-unknown-linux-gnu; sha=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282 ;; \
      *) echo "no rustup-init for $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl --proto '=https' --tlsv1.2 -fsS --retry 5 -o /tmp/rustup-init \
      "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${triple}/rustup-init"; \
    echo "${sha}  /tmp/rustup-init" | sha256sum -c -; \
    chmod 0755 /tmp/rustup-init; \
    /tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain "${RUST_TOOLCHAIN}" \
      ${RUST_COMPONENTS:+--component "${RUST_COMPONENTS}"}; \
    rm /tmp/rustup-init; \
    rustc --version

# The checkout is mounted, and is owned by whoever cloned it: `classis-core`'s build script reads
# its tags through libgit2, which refuses a repository another account owns unless told otherwise.
RUN printf '[safe]\n\tdirectory = *\n' > /etc/gitconfig

# The build needs no root: it reads the toolchain and writes only the mounted checkout. The build
# script runs the image with `--userns=keep-id` and `--user`, as the caller's own UID, so what it
# writes stays the caller's; this UID, which has no account, is the one a plain `run` gets.
USER 10001:10001
WORKDIR /src
