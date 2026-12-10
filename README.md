# Classis

[![Release](https://img.shields.io/github/v/release/neteye-platform/classis?display_name=release&label=release)](https://github.com/neteye-platform/classis/releases/latest)
[![CI](https://github.com/neteye-platform/classis/actions/workflows/ci.yml/badge.svg)](https://github.com/neteye-platform/classis/actions/workflows/ci.yml)
[![Checks](https://github.com/neteye-platform/classis/actions/workflows/checks.yml/badge.svg)](https://github.com/neteye-platform/classis/actions/workflows/checks.yml)
[![Audit](https://github.com/neteye-platform/classis/actions/workflows/audit.yml/badge.svg)](https://github.com/neteye-platform/classis/actions/workflows/audit.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

**Classis** is a Rust implementation of OpenTelemetry
[OpAMP](https://opentelemetry.io/docs/specs/opamp/)-based fleet management: an
API-first **Server** that manages a fleet over the protocol and exposes an
OpenAPI-described REST API for any UI or portal, and a **Client** that
supervises many managed processes at once — OpenTelemetry Collectors and,
through plugins, foreign agents that do not speak OpAMP. The work is driven by
a written **specification** ([`docs/SPECIFICATION.md`](docs/SPECIFICATION.md))
and an **architecture overview**
([`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)) that lists its key decisions.
How much of the protocol each end implements is tracked in
[`docs/CONFORMANCE.md`](docs/CONFORMANCE.md); candidate measures for hardening
the Client–Server link further are collected — as a backlog, not as decisions —
in [`docs/HARDENING.md`](docs/HARDENING.md).

> **📖 Running it? Read the [User Manual](docs/manual/README.md)** — what each
> end can do, how to start it, and every configuration key, split into
> [Server](docs/manual/server.md) and [Client](docs/manual/client.md). Setting
> up a fleet for the first time? Start with
> [Setting up a fleet](docs/manual/setup.md): the proxy's certificate, both
> configurations, and enrolment, in order.
>
> **The Server no longer terminates TLS**: it speaks plain HTTP behind a
> reverse proxy that terminates TLS 1.3, and admits every Agent by its bearer
> token. Where the instructions below and in the manual give the Server a
> certificate or a `[tls]` section, that certificate belongs to the proxy; the
> Server refuses the section.
>
> For agent instructions, see [`AGENTS.md`](AGENTS.md) — the single source of
> truth for all coding agents.

## Overview

A telemetry fleet is a heap of agents on a heap of machines, each configured by
a local file. That works for one agent and breaks down for a fleet: changing
what a hundred agents do means reaching a hundred machines, and nobody can say
with certainty what each one is _actually_ running. Configuration drifts,
rollouts are ad-hoc, and a bad configuration shows up as missing telemetry
rather than as a report.

[OpAMP](https://opentelemetry.io/docs/specs/opamp/) — the Open Agent Management
Protocol — closes that loop: an agent accepts configuration over the protocol
and reports back what it applied and how it is doing. **Classis** is a Rust
implementation of both ends, built for a _heterogeneous_ fleet — OpenTelemetry
Collectors **and** agents that were never built to speak OpAMP:

- **Server** — an API-first control plane (Linux). It holds the configuration
  the fleet should run, tracks what each agent reports back, and only
  reconfigures an agent whose configuration actually differs. Its contract is an
  **OpenAPI-described REST API**, so any UI or portal can read the fleet's state
  and change what it runs; the Server ships only a rudimentary UI of its own and
  is built to be integrated into an existing portal.
- **Client** — one process, installed as a native operating-system service on
  Linux, macOS, and Windows and able to update its own binary in place. In
  **Supervisor Mode** it runs **many supervisors at once**, each managing one
  process, applying the configuration it is sent and reporting health and
  effective configuration back, all over one connection to the Server. Every
  supervisor also exposes a **Supervisor Endpoint** on loopback — not a mode of
  its own, but part of what a supervisor is — because the Collector's
  `opampextension` is a _client only_ and needs something to connect to; a
  Collector carrying it reports through that endpoint instead of being watched
  from outside. A Collector supervisor
  manages a Collector natively; a **custom supervisor** manages a **foreign
  agent** — an agent of a kind the project does not already know, needing a
  plugin written for it — by translating its lifecycle into the protocol.
- **Plugins over a hexagonal core** — supervisors are plugins behind stable
  ports. Bringing a new kind of process under management means writing a plugin,
  not changing the core, so the same control loop reaches agents OpAMP was never
  designed for.
- **The protocol, in full and on the record** — both ends implement OpAMP as
  completely as the protocol allows, against a pinned upstream version, with
  every capability's status and maturity written down in
  [`docs/CONFORMANCE.md`](docs/CONFORMANCE.md) rather than left to be
  discovered.

The goal is one place — reachable by any UI — to decide what every agent in the
fleet runs and to see what each one is really running, whether or not it speaks
OpAMP. The full problem statement, goals, vocabulary, and non-goals live in the
**specification** ([`docs/SPECIFICATION.md`](docs/SPECIFICATION.md)).

## Architecture

The picture keeps the shape of the
[OpAMP reference architecture](https://opentelemetry.io/docs/specs/opamp/) — a
supervisor owning a Collector, exchanging OpAMP with a backend — and extends it
with what makes Classis different: an **API-first Server** on two listeners,
whose contract is an OpenAPI REST API, a single **Client**, **Supervisors**
whose compiled-in kinds each know their agent behind a hexagonal core — each
exposing a **Supervisor Endpoint** for a Collector that speaks the protocol
itself — and a **Connection Pool** that carries many Agents over few
connections, every one of them admitted by an access token.

![The Server's Operator plane, operator's socket and Agent plane, a reverse proxy that terminates TLS 1.3 in front of the Agent plane, and a Client whose Supervisors, Connection Pool and state file reach it with an access token](docs/images/architecture.png)

_The source is [`docs/images/architecture.excalidraw`](docs/images/architecture.excalidraw):
open it in [Excalidraw](https://excalidraw.com), and export the PNG again after
an edit._

On the wire the Server sees only **Agents**, told apart by `instance_uid` and
never by the connection that carried them — so whether an Agent is a Supervisor
running a Collector or a Foreign Agent, or a Collector reporting through its own
`opampextension`, is invisible to it. Every connection to the **Agent plane** is
reached through a reverse proxy that terminates TLS 1.3, and every OpAMP
exchange and package download on it carries a bearer access token. A host gets
its token by enrolling with the key of the Space it joins, with no operator
approval; the **Operator plane**, where the REST API and the UI live, is a
listener of its own and stays on the loopback unless it is published behind a
password. The Supervisor Endpoint is bound to loopback and admits only the
process its Supervisor started, by a token. A Supervisor's **kind** is the
authority on its agent: `collector` serves every Collector, with or without the
extension; `command` runs any other program and observes it from the outside.
Adding a new kind of managed process means writing another kind against the same
ports — the core does not change. The terms used here (Server, Client, Agent,
Client Modes, Supervisor Endpoint, Connection Pool, Foreign Agent, Plugin, Port,
Selector, Package, Deployment, …) are defined in
[`docs/SPECIFICATION.md`](docs/SPECIFICATION.md).

## Prerequisites

- [VS Code](https://code.visualstudio.com/) with the
  [Dev Containers](https://marketplace.visualstudio.com/items?itemName=ms-vscode-remote.remote-containers)
  extension, or any DevContainer-compatible IDE
- Docker / Podman (rootless) available on the host

## Getting Started

1. Open the repository in VS Code and choose **Reopen in Container**. The Dev
   Container and the preconfigured agent extensions build automatically, and the
   container enables the repository's git hooks ([`.githooks/`](.githooks/)): no
   commit on `main`, and the checks run before a push. Working outside the
   container? Enable them yourself, once per clone: `git config core.hooksPath
   .githooks`.
2. Authenticate your coding agent inside the container (for Claude Code: `claude
   login`).
3. Start working with the agent. Drive the work from the specification and the
   architecture overview.

## Build, Test & Run

The toolchain is **Rust stable**, provided by the Dev Container; the code is one
Cargo workspace with eight crates — `opamp` (the OpAMP communication layer,
publishable on its own, with an Agent's client and a server endpoint with their
TLS and listener behind the `client` and `server` features),
`classis-core` (what both ends share beyond the protocol), `classis-server` (the
Server), `classis-agent` (the Client, in all its modes), `classis-tools` (the
operator command-line tools), `classis-admin` (the operator's commands for
Spaces, the program `classis-server-cli`, answered by the Server over its local
admin socket), `oauth-token` (the client-credentials grant and bearer parsing),
and `oauth-registration` (dynamic registration). This section is the single
source for build/test/run commands — both humans and agents rely on it
(AGENTS.md links here).

- **Build:** `cargo build --workspace`
- **Test:** `cargo test --workspace`
- **Lint:** `cargo fmt --all --check && cargo clippy --workspace --all-targets
  -- -D warnings`
- **Lint `opamp` per feature:** `for f in "" client server; do cargo clippy -p
  opamp --all-targets --no-default-features --features "$f" -- -D warnings;
  done` — inside the workspace Cargo builds `opamp` once with every feature any
  crate asks for, so only a build of each feature on its own shows that it
  stands alone.
- **Test and lint the OAuth crates per feature:** `cargo test -p oauth-token -p
  oauth-registration --locked --all-features` and `for f in "" client server; do
  cargo clippy -p oauth-token -p oauth-registration --all-targets --locked
  --no-default-features --features "$f" -- -D warnings; done` — their tests need
  features the workspace build alone does not turn on for a crate's own test
  targets, and every optional feature is verified separately, for the same
  reason as with `opamp`.
- **Lint and test `classis-agent` with fewer Supervisor kinds:** `cargo clippy
  -p classis-agent --all-targets --no-default-features -- -D warnings && cargo
  test -p classis-agent --no-default-features` — a wrapped kind, when the code
  base carries one, is a feature, so only these show that a build leaving one
  out compiles and refuses its `type`.
- **Check the Windows build:** `cargo xwin clippy -p classis-agent --all-targets
  --target x86_64-pc-windows-msvc -- -D warnings` (needs `cargo install
  cargo-xwin` and `rustup target add x86_64-pc-windows-msvc`; the Dev Container
  carries the `llvm-lib` it requires). Worth running whenever a change touches
  platform-gated code or the tests around it: CI builds the Client on Windows
  and macOS, and a `#[cfg(unix)]` mistake compiles perfectly well on Linux.
- **Check the supply chain:** `cargo deny check` (needs `cargo install
  cargo-deny`): advisories, licences, sources and banned crates, as
  [`deny.toml`](deny.toml) sets them; reviewed advisories are recorded there
  with a reason. The fuzz targets keep a lockfile of their own, so the gate runs
  again on that graph with `cargo deny --manifest-path fuzz/Cargo.toml check
  --allow advisory-not-detected` — only the main graph owns the root-only
  exceptions and validates them, so that one lint alone is relaxed for the fuzz
  graph
- **Fuzz a parser:** `cargo +nightly fuzz run <target> fuzz/corpus/<target>
  fuzz/seeds/<target>` (needs `cargo install cargo-fuzz` and a nightly
  toolchain); the targets are listed in [`fuzz/Cargo.toml`](fuzz/Cargo.toml),
  and every parser that reads bytes from the network or a downloaded artifact
  has one (specification Q-2)
- **Check interop against `opamp-go`:** `cargo test -p classis-agent --test
  interop_opamp_go -- --ignored --nocapture --test-threads=1` (needs a Go
  toolchain on `PATH`, which nothing else here needs and the Dev Container does
  not ship); the scheduled `Interop` workflow runs it weekly, and
  [`interop/README.md`](interop/README.md) says what it covers and how a red run
  is triaged
- **Make development certificates:** `scripts/dev-pki.sh` — the Client refuses a
  plaintext endpoint off the loopback; the script runs the operator tool's
  `classisctl pki init`, no other tool, and writes the set and a `server.toml`
  and `supervisor.toml` to `.dev-pki/`. A Client
  runs only once it is enrolled (`supervisor enrol <base-url> <key>`, with the
  enrolment key of a Space); create one and print its key with `cargo run -p
  classis-admin -- --socket .dev-pki/admin.sock space create lab`. Its
  `enrol-command` prints the install one-liner only when that `server.toml` sets
  `public_url`; unset, it refuses. The VS Code launch configurations run the
  script when `.dev-pki/` has no configuration yet. An older
  `.dev-pki/server.toml` needs `admin_socket` set to the absolute path of
  `.dev-pki/admin.sock` before the Server can use that socket.
- **Run the Server:**
  `cargo run -p classis-server -- --config .dev-pki/server.toml`
- **Run the Client:**
  `cargo run -p classis-agent -- --config .dev-pki/supervisor.toml`
- **Run the operator tool:** `cargo run --bin classisctl -- package fetch`
  (fetch a known agent's release and hand it to the Server), `cargo run --bin
  classisctl -- package --help` (build, hash, and sign an artifact out of any
  program) or `cargo run --bin classisctl -- pki --help` (the fleet's
  certificates) — documented in [the manual](docs/manual/tools.md). Every
  release also publishes it for Linux and macOS.

Both binaries read a TOML configuration file, and every Server setting has a
default; the Client runs only once it is enrolled. The annotated examples live
in [`config/`](config/). [`scripts/check-rust.sh`](scripts/check-rust.sh) runs
exactly these build/test/lint commands, locally through `scripts/check-all.sh`
and in CI as the `rust` job of
[`.github/workflows/checks.yml`](.github/workflows/checks.yml);
[`.github/workflows/ci.yml`](.github/workflows/ci.yml) additionally checks the
Client on Windows and macOS and release-builds the Client for Linux, Windows,
and macOS and the Server for Linux.

**Releases**: the version is `[workspace.package] version` in
[`Cargo.toml`](Cargo.toml). A release starts when a person with write access
pushes the `v<version>` tag, `v0.1.0` say, on the commit of `main` that carries
it, and the run fails when the tag and the file disagree or the commit is not on
`main`. Its `sign` job waits until a second person with write access approves it
in the environment `Package Signing`, then signs every Client archive with the
key that environment holds. A release publishes one archive per platform,
`supervisor_<version>_<os>_<arch>.tar.gz` for Linux, macOS and Windows on the
architectures each ships on, a `.sig` beside each Client archive, which carries
the certificate of the release's Package Signer and which the Server and every
Client verify up to the Package Roots compiled into them, a CycloneDX SBOM
`<stem>.cdx.json` beside each archive of the Client and of the operator tool,
and a `SHA256SUMS` file. Every asset is a subject of one build-provenance
attestation, which the workflow verifies before it creates the release; an
operator checks a download with `gh attestation verify SHA256SUMS --repo
neteye-platform/classis --signer-workflow
neteye-platform/classis/.github/workflows/release.yml` and then `sha256sum -c
--ignore-missing SHA256SUMS`. The files are named after the **Set** an operator
uploads them to, not after the product inside them — and the program inside them
and its configuration file are called `supervisor` too. The dpkg/rpm/MSI package
and the service carry the **product's** name, `classis`: that is the name that
identifies an _installation_, and a second one is a second build rather than a
flag. The fields are separated by `_` because a name and a version both contain
`-`, and the last two are exactly what an Agent reports as `os.type` and
`host.arch` (`linux_amd64`, `darwin_arm64`, …), so uploading a whole release
under one package name needs no translation. Started by hand it is a dry run: it
builds and packs everything, and signs and publishes nothing. Before it builds
anything at all it checks that the version is still free — a `v<version>` tag or
a release already carrying that number fails the run on the spot, dry or not, so
a forgotten bump costs seconds rather than five build jobs — and the built
binary must report the version the artifacts are named after. Each archive is
also a ready package artifact: the same file an operator downloads is the one a
fleet is handed for a Client
[self-update](docs/manual/client.md#updating-the-client-itself).

The **Server** ships as a container image and nowhere else:
`ghcr.io/neteye-platform/classis-server:<version>` for `linux/amd64` and
`linux/arm64`, built by
[`packaging/container/Containerfile`](packaging/container/Containerfile) from
the Server binary and the operator's `classis-server-cli` the release built and
checked, on a distroless base pinned by digest, with no shell, running as UID
65532. The release pushes it by digest, attests the digest, verifies it, and
only then tags it with the version; there is no `latest` tag, and the release
notes name the digest to deploy. Its SBOMs —
`server_<version>_linux_<arch>.cdx.json` and
`classis-server-cli_<version>_linux_<arch>.cdx.json` — sit beside the other
assets. Check an image with `gh attestation verify
oci://ghcr.io/neteye-platform/classis-server@<digest> --repo
neteye-platform/classis --signer-workflow
neteye-platform/classis/.github/workflows/release.yml`; running it is in [the
Server's manual](docs/manual/server.md#in-a-container).

## Usage

This section is a tour. The complete operator reference — every option and every
configuration key of both ends — is the
**[User Manual](docs/manual/README.md)**:
[Setting up a fleet](docs/manual/setup.md) · [Server](docs/manual/server.md) ·
[Client](docs/manual/client.md) · [Command-line tools](docs/manual/tools.md).

A minimal closed control loop on one machine:

1. **Start the Server:**
   `cargo run -p classis-server -- --config config/server.toml` — it serves two
   planes on two ports.
   The **Agent plane** on `4320`: the OpAMP endpoint at `/v1/opamp` (plain HTTP
   **and** WebSocket)
   and the package downloads the offers point at, both behind a bearer token,
   and the two routes a host gets its token from, `/v1/enrol` and `/v1/token`.
   The **Operator plane** on
   `127.0.0.1:4321`: the REST API under `/api/v1/`, the API docs,
   and the bundled UI at `/` — on loopback, because it is open until
   `[rest.auth]` guards it with Basic credentials.
2. **Enrol and start a Client:** a Client runs only once it is enrolled.
   `cargo run -p classis-agent -- --config config/supervisor.toml enrol
   <base-url> <key>` registers the host with the Server using the enrolment
   key of a Space and writes `state.json` in the state directory; create the
   Space first with `cargo run -p classis-admin -- --socket
   fleet-run/admin.sock space create lab`, which prints its key. Then
   `cargo run -p classis-agent -- --config config/supervisor.toml` — it
   connects over WebSocket with its access token, reports its description and
   health, and appears in the fleet. With no `endpoint` in the file it connects
   to the Server it enrolled at: `ws://127.0.0.1:4320/v1/opamp` for an
   `http://127.0.0.1:4320` base. The Server speaks plain HTTP, and the Client
   accepts plaintext to the loopback alone. Point `endpoint` at an `http://` or,
   through a proxy, `https://` URL to use the polling transport instead.
3. **Open the UI** at <http://127.0.0.1:4321/> — the Agent is listed as
   _Connected_. Press **Configurations**, create a Configuration with its
   configuration text, and press **OK**. Then press **Deployments**, create a
   deployment whose Selector (`key=value` pairs an Agent's reported attributes
   must equal, never empty) matches the Agent, add the Configuration, press
   **OK**, and press the row's **Roll out** — a Configuration reaches Agents
   only through a Deployment.
4. **Watch the loop close:** a WebSocket Client the Deployment claims receives
   the configuration within a second, an HTTP Client on its next poll. The Agent
   stores it (under its `state_dir`), reports it **Applied** with the matching
   hash, and its effective configuration shows up in the table. Distributing the
   same configuration again sends nothing — the config-hash comparison gates
   every push. An Agent receives every Configuration its Deployment holds for
   its type as named entries and merges them itself; an Agent in no Deployment
   is left running what it already runs.

The same operations are available to any portal through the REST API — the
OpenAPI document at `/api/v1/openapi.json` is the contract to generate a client
from:

```console
$ curl http://127.0.0.1:4321/api/v1/agents                   # the fleet, with reported attributes
$ curl http://127.0.0.1:4321/api/v1/configurations           # every Configuration
$ curl -X PUT -H 'Content-Type: application/json' \
       -d '{"service_name": "otelcol", "body": "receivers: {}"}' \
       http://127.0.0.1:4321/api/v1/configurations/linux-base  # content for one Agent type
$ curl -X PUT -H 'Content-Type: application/json' -d '{"selector": {"os.type": "linux"}}' \
       http://127.0.0.1:4321/api/v1/deployments/linux       # aimed at a subset
$ curl -X PUT http://127.0.0.1:4321/api/v1/deployments/linux/configurations/linux-base
$ curl -X POST http://127.0.0.1:4321/api/v1/deployments/linux/rollout  # distribute

# Content the agent reads by path rather than is configured with: written next
# to the
# configuration under its own name, never passed to the process as configuration.
$ curl -X PUT -H 'Content-Type: application/json' \
       -d '{"service_name": "otelcol", "body": "rules: []", "role": "supplementary"}' \
       http://127.0.0.1:4321/api/v1/configurations/ruleset

# A Package is identified by its Agent type and version, with one entry per
# platform;
# each Agent is offered the entry that fits it. An entry is offered only with a signature that
# verifies up to the Package Roots compiled into the Server and the Client — the `.sig` a release
# publishes beside each archive. Only the Client's own Package, `supervisor`, is
# signed
# today; no other Package can be delivered yet. Saving stages it: nothing reaches the fleet until
# a Deployment holding it is rolled out.
$ curl -X PUT http://127.0.0.1:4321/api/v1/packages/supervisor/0.1.0
$ curl -X PUT --data-binary @supervisor_0.1.0_linux_amd64.tar.gz \
       http://127.0.0.1:4321/api/v1/packages/supervisor/0.1.0/entries/linux/amd64
$ curl -X PUT -H 'Content-Type: application/json' \
       -d "{\"signature\": \"$(cat supervisor_0.1.0_linux_amd64.tar.gz.sig)\"}" \
       http://127.0.0.1:4321/api/v1/packages/supervisor/0.1.0/entries/linux/amd64/signature
$ curl -X PUT http://127.0.0.1:4321/api/v1/deployments/linux/packages/supervisor/0.1.0
$ curl -X POST http://127.0.0.1:4321/api/v1/deployments/linux/rollout
```

The Server serves no TLS: put a reverse proxy that terminates TLS 1.3 in front
of it, and give the Client the proxy's `wss://` or `https://` endpoint — plus
`ca_file` under `[tls]` when the proxy's certificate comes from a private CA.
`[tls]` and `[rest.tls]` in `server.toml` are refused at startup. A Windows
Server 2019 host has no TLS 1.3 to install with, so for those the proxy also
accepts TLS 1.2 ([the install one-liner](docs/manual/server.md#the-install-one-liner)).

### Running as an OS service

The Client registers _itself_ as a native service on Linux (systemd), macOS
(launchd), and Windows (SCM):

```sh
supervisor service install --config /etc/opamp/supervisor.toml     # system service (root/Administrator); starts nothing
supervisor enrol https://fleet.example <key>                   # enrols the host, starts the service, lets it start at boot
supervisor service status
supervisor service stop
supervisor service start                                       # after a stop
supervisor service uninstall                                   # never deletes layout or state
supervisor reset                                               # leaves the fleet: deletes the state directory
```

- **A host runs nothing until it is enrolled.** `service install` registers the
  service but neither starts it nor lets it start at boot. `enrol` takes the
  Server's base URL and the Space's enrolment key, writes `state.json` in the
  state directory (owner-only), hands it to the account the service runs as,
  and starts the service and lets it start at boot. A Client without
  `state.json` refuses to start and names `enrol`. `reset` is local, refuses
  while the service runs, and never contacts the Server.
- **One service per build:** the service is named after the product,
  `classis`, with no suffix and nothing to look up — so the verbs above take
  no name at all. A second installation on one host is a second _build_ with its
  own `PRODUCT_NAME`, not a runtime flag.
- **Two roots:** `--root <dir>` given alone puts everything under the one
  directory it names; nothing is ever installed to a fixed path. Without it, a
  Linux system install splits the defaults: the executable layout —
  `versions/supervisor-<version>-<commit>/` and the `current` pointer the
  service runs from — lives at `/opt/classis`, while `supervisor.toml` and the
  default `state/` directory stay at `/var/lib/classis` (SELinux never lets
  systemd execute a binary under `/var/lib`). `--data-root <dir>` names that
  second half explicitly. macOS, Windows and user scope keep one directory for
  everything — including a Windows host installed by the MSI, where `Program
  Files` holds the delivered payload and the layout goes under
  `%ProgramData%\classis`, because the self-update rewrites the layout at
  runtime and `Program Files` is not a tree a service account should be able to
  write.
- **Scope:** `--user` targets the user-level manager (development); the default
  is a system service that starts at boot.
- Stopping the service sends the OpAMP `agent_disconnect` goodbye (`SIGTERM` on
  Unix, an SCM stop control on Windows); after a crash the manager restarts the
  service, after an explicit stop it stays down.
- **Self-update**: the Client is always its own Agent, so the Server can see
  which version each host runs. Letting the Server _replace_ that version is a
  consent that stands by default and takes only the package named after the
  Client's own Agent type, `supervisor` — anything else is refused, because a
  package aimed at the whole fleet would otherwise be written over the Client
  itself:

  ```toml
  [packages]
  self_update = true               # the default; false keeps this Client's update manual
  ```

  A new version is staged beside the running one under `versions/`, run once to
  prove it is this program at the version offered, and switched to by moving
  `current`. The Client then exits and the service manager starts the new
  version; one that does not reach the Server within a few restarts is rolled
  back to its predecessor, and either outcome is reported to the Server by
  whichever version came up.

The **`Service smoke` workflow** exercises the real thing on an ephemeral runner
— install, `enrol` against a Server that admits by bearer token, the Agent
appearing in the fleet, its process killed and brought back by the manager, an
explicit stop that stays stopped, uninstall. It runs weekly and on demand rather
than per push (it installs a system service and waits on timers), on Linux,
macOS and Windows. The test is
`crates/classis-agent/tests/service_smoke.rs`; it is `#[ignore]`d, so an ordinary
`cargo test` never installs anything.

What still needs a human, per platform: starting at **boot** (a runner never
reboots), the logs (`journalctl -u classis` on Linux, Console/`log show` on
macOS), the Agent in the fleet UI, and an **SELinux-enforcing host** (Fedora,
RHEL, or SUSE 16 with `getenforce` answering `Enforcing`): the `.rpm` install
must start — a service dying with `status=203/EXEC` and an AVC denial in
`ausearch -m avc` is the failure keeping the programs under `/opt` prevents.
Each wrapped kind — Telegraf, Icinga 2 with its plugins, GLPI Agent with its
tasks — under the packaged account `classis` and under `--run-as root`: it
starts, reports, and its `sudo` or setuid helpers still work. Known platform
gaps: launchd `status` is advisory and `install` does not auto-start there. The
SCM still discards a Windows service's stderr, but the service now writes its
own rotating log under `<state_dir>/logs` on every platform, which is where to
look when the manager shows a service that will not start.

## Project Layout

```text
README.md             # overview & setup for humans
AGENTS.md             # single source of truth for coding agents
docs/manual/         # the user manual: setting up a fleet, then Server, Client, and the operator tools, option by option
docs/SPECIFICATION.md # the specification: problem, goals, vocabulary
docs/GLOSSARY.md      # the vocabulary everyone uses, kept current inline
docs/CONVENTIONS.md   # how this project writes what no check decides, kept current inline
docs/ARCHITECTURE.md  # the system as it currently stands
docs/CONFORMANCE.md   # OpAMP Protocol Baseline + capability conformance matrix
docs/SECURITY-MODEL.md # the Dev Container, secrets, pinned actions, the fleet trust model, supported versions
docs/HARDENING.md     # candidate hardening measures for the Client-Server link (a backlog, not decisions)
crates/               # Cargo workspace: opamp (shared) · classis-core · classis-server · classis-agent · classis-tools (the operator tool) · classis-admin (operator's Spaces commands, the program classis-server-cli, over the Server's admin socket)
config/               # annotated example configuration files (server.toml, supervisor.toml)
packaging/            # what release.yml packs with: Linux maintainer scripts, the WiX sources, the Server's Containerfile
scripts/              # consistency checks and sensors (check-all.sh runs them all), run in CI
interop/              # the Go side of the interop check against opamp-go
dev/                  # the development stores — rustfs (S3) and PostgreSQL — run on the host
rust-toolchain.toml   # pinned Rust toolchain (an exact stable release + rustfmt + clippy)
.githooks/            # git hooks: refuse a commit on main and a push while the checks are red
.github/              # CI workflows, issue & pull request templates
renovate.json         # Renovate: the organisation preset, with Cargo
requirements kept as ranges
.devcontainer/        # Dev Container definition (base image + Features + the OTLP forwarder)
.vscode/              # shared editor settings
.editorconfig         # editor-neutral formatting baseline
.gitattributes        # line-ending normalization (LF everywhere).
 agents/skills/       # the procedures of AGENTS.md as Agent Skills, one
 directory each
.claude/CLAUDE.md     # pointer for Claude Code to read AGENTS.md
.claude/skills/       # pointers (one symlink per skill) for Claude Code to read .agents/skills/
.claude/settings.json # Claude Code permissions: deny reading .env files (see docs/SECURITY-MODEL.md)
```

## Dev Container

The environment is defined by
[`.devcontainer/devcontainer.json`](.devcontainer/devcontainer.json): a prebuilt
base image with Dev Container Features and VS Code extensions layered on top —
no Dockerfile. Customise it by adding Features, switching the base image, or
adding extensions. Features are pinned by major tag and resolved in the
committed `devcontainer-lock.json`. Extensions are listed by identifier only,
because a published extension version cannot be repointed and a version suffix
is VS Code-specific.

### The development stores run beside it

The development stores — rustfs, an S3-compatible store, and PostgreSQL — are a
Compose project of their own in [`dev/`](dev/README.md). They run on the
**host**, apart from the container, and are started when you want them:

```sh
docker compose -f dev/compose.yaml up -d     # on the host, from the repository root
```

The container reaches them through the host:
[`.devcontainer/forward-dev-stores.sh`](.devcontainer/forward-dev-stores.sh)
puts them on the container's loopback on every start, so `127.0.0.1:9100` and
`127.0.0.1:5432` inside the container are the stores on the host.

### Host container management

The Dev Container deliberately has **no access to the host Docker daemon**: the
socket is not mounted. To manage the host's containers from VS Code, run the
**Container Tools** extension (`ms-azuretools.vscode-containers`) on the
**host** side: install it in your host VS Code.
[`.vscode/settings.json`](.vscode/settings.json) already pins it to run locally
via `remote.extensionKind`, so it keeps talking to the host engine even when
this folder is reopened in the container.

## Coding Agents

This Dev Container preinstalls the **Claude Code** and **Mistral Vibe** VS Code
extensions (see
[`.devcontainer/devcontainer.json`](.devcontainer/devcontainer.json)); other
agents (OpenAI Codex, Cursor, OpenCode, GitHub Copilot) work too once you add
them.

The rules every agent follows live in [`AGENTS.md`](AGENTS.md), and only there.
An agent that cannot read it natively gets a pointer file instead.
[`.claude/CLAUDE.md`](.claude/CLAUDE.md) is the one shipped here; it carries the
pointer and no rules of its own ([`AGENTS.md` §3](AGENTS.md#3-decisions)). It
exists for one gap only: Claude Code loads `CLAUDE.md`, not `AGENTS.md`, tracked
upstream as
[anthropics/claude-code#34235](https://github.com/anthropics/claude-code/issues/34235).
Once that lands, delete the pointer file rather than keeping a second file to
maintain.

The procedures those rules name (planning a feature, reviewing a change,
revising the design) are Agent Skills under
[`.agents/skills/`](.agents/skills/), the open format and the directory Codex,
Gemini CLI, and Cursor read. An agent invokes one by name (`/review`) or picks
it up when the task matches its description. Claude Code reads `.claude/skills/`
only, so that directory holds one symlink per skill into `.agents/skills/`; a
directory-level symlink is not followed. The symlinks are pointers of the same
kind as `CLAUDE.md`, tracked upstream as
[anthropics/claude-code#31005](https://github.com/anthropics/claude-code/issues/31005).
Delete them when that lands, and add one for every skill added meanwhile. A rule
is enforced only by what every agent hits: the git hooks under
[`.githooks/`](.githooks/), the checks, and the repository settings below. A
tool's own configuration is not used to enforce one, because a gate that one
agent honours and the next does not looks like a rule and is not one.

## Repository settings

Some of this project's rules cannot be enforced by files in the repository
([`AGENTS.md` §6](AGENTS.md#6-project-rules)). They are settings on the GitHub
repository itself, configured once by a maintainer and worth re-checking after a
repository move or transfer:

- a **ruleset on `main`** that requires pull requests with one approving review
  after the last push (it also asks for a code owner's, which nothing enforces
  while the repository has no `CODEOWNERS` file), merges by squash only, keeps
  the history linear, blocks force pushes and branch deletion, and requires the
  organisation's **common-pull-request-checks** (CodeQL, the pull request title,
  pre-commit, Semgrep, Trivy FS and Trivy Config) as status checks. The jobs of
  the **Checks** and **CI** workflows run on every pull request but are not
  required by the ruleset;
- a **ruleset on every branch** that requires signed commits;
- a **ruleset on tags** that blocks updates, deletions and force pushes and
  requires signatures. It leaves creating a tag to everyone with write access,
  who may release;
- the **environment `Package Signing`**. Its deployment rule admits the tags
  `v[0-9]*.[0-9]*.[0-9]*` and no branch. It has one required reviewer, from a
  team of the people with write access, with _Prevent self-review_, and
  administrators may not bypass it. Its secret `PACKAGE_SIGNING_KEY` is the
  base64 of a Package Signer's Ed25519 key in PKCS#8 DER, made by an admin on a
  machine of their own and then deleted; the certificate the Package Root's
  custodian issues for it is `packaging/package-signer.der`. Replacing it is a
  new key, a new certificate from the same Root, a new secret and a reviewed
  change to that file; no installation changes. The reviewer approves a run only
  when the push of a `v<version>` tag started it and the tag names a commit of
  `main`;
- enable **secret scanning with push protection**, the only mechanical backstop
  behind the secrets rule ([`AGENTS.md` §7](AGENTS.md#7-secrets)), which is
  otherwise carried by review alone;
- enable **private vulnerability reporting** (see [`SECURITY.md`](SECURITY.md)).
- after the first release that pushes the Server's image, set the package
  **`classis-server`** on `ghcr.io` to **public** and linked to this repository:
  a package a workflow publishes for the first time is private, and operators
  pull the image without an account.

## Template

- **Template release:** unreleased — the release of
  [NUC](https://github.com/hivevm/nuc) this repository carries; a project moves
  the line when it takes up a later one.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the workflow (specification-driven,
small reviewable changes) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) for the
community standards we expect of everyone taking part. Security issues: please
follow [`SECURITY.md`](SECURITY.md) instead of opening a public issue.

## License

Licensed under either of the [MIT License](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your option — see also
[`NOTICE`](NOTICE).
