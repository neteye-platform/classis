# Architecture — Classis

> The system **as it stands today**: the parts it is built from, what each is
> responsible for, how they fit together, and the
> [key decisions](#key-decisions) that shape them. It describes; it records no
> history. It is updated in the same change as the structure it describes.
>
> **Kept current by:** Markus Brigl. A document everyone may edit and nobody
> owns is the one that goes stale.
>
> **Last design revision:** none yet, due after 20 changes. The revision that
> ran moves the date; the number is this project's to set; the human counts the
> changes outside `docs/` since the date.

## Context

What sits outside the system and what crosses its boundary. A diagram earns its
place here more than anywhere else, and none beats one that has stopped being
true.

```text
 operator ── REST ───────────────▶ Operator plane :4321 ─┐
                                                         │  Server (Linux)
 Client ──── OpAMP, bearer token ──▶ Agent plane :4320 ──┘   │
   │                                                         ├─▶ data_dir: fleet state,
   │                                                         │   spaces, clients,
   │                                                         │   artifacts by SHA-256
   │                                                         └─▶ Package Repository, another
   │                                                             party's directory, read once
   ├── Supervisor Endpoint (loopback) ◀── a Collector's opampextension
   ├── Managed Processes: Collector, any command — where a process account is registered, under
   │     it, started by the second service over a Unix socket or named pipe
   ├── package downloads: the Server's own origin, and no other
   ├── own-telemetry destinations: OTLP/HTTP, as the Server offers them
   └── service manager: systemd or the Windows SCM
```

- **Operators** drive the fleet through the REST API on the Operator plane,
  guarded by `[rest.auth]` beyond the loopback.
- **Clients** reach the Agent plane over OpAMP — WebSocket or plain HTTP —
  through a reverse proxy that terminates TLS 1.3; the Server itself speaks
  plain HTTP to the proxy. A host belongs to one Space and enrols once, with
  that Space's enrolment key, for a client of its own and an access token; every
  OpAMP exchange and package download then carries the token as a bearer
  credential, and no client certificate is asked for.
- **Managed Processes** run on the Client's host under a Supervisor each; a
  Collector reports through its own `opampextension` to the Supervisor Endpoint,
  which admits only the process its Supervisor started.
- **Package downloads** come from the Server alone: every artifact is uploaded
  to it, or read at startup from the Package Repository another party wrote
  into a directory for it, and a Client fetches only from its own Server's
  origin. What arrives is checked against its hash and its signature, made by a
  Package Signer that a Package Root compiled into the Client issued.
- **The service manager** starts the Client and restarts it after a self-update.
  Where a process account is registered, it also runs the second service, which
  starts the Managed Processes under that account.
- **Upstream**, the opamp-spec release named as the Protocol Baseline in
  [`CONFORMANCE.md`](CONFORMANCE.md) fixes the wire format.

## Building blocks

The parts the system is made of, each with one responsibility, named in the
vocabulary of [`GLOSSARY.md`](GLOSSARY.md). One level deep, deeper only where
the size of a part earns it. The golden path and the test pattern an agent
copies from are named here.

Eight crates in one workspace:

- **`opamp`** — the OpAMP communication layer, publishable on its own. Always
  the generated types, framing and the endpoint's body rules. Behind `client`,
  an Agent's protocol state machine, the two transports, and
  `client::connection`, which builds a connection, its TLS and its HTTP client
  from a `Connection` the application fills in, and hands a server's `401` with
  its `WWW-Authenticate` challenges to the application. Behind `server`, the
  endpoint around a `Handler`, `server::listen`, the listener with its TLS and
  its bounds on connection setup, and `server::pace`, the floor every body and
  WebSocket message it serves is held to. The server side takes a WebSocket over
  through hyper's upgrade and reads its frames with `tokio-tungstenite`, the
  library the client side uses too. `tls` reads PEM and installs the aws-lc-rs
  provider. It reads no file and knows nothing of this project.
- **`classis-core`** — what the Server and the Client implement identically
  beyond the protocol: the version, the platform aliases, the statement a
  package signature covers, when a certificate counts as ending, what a
  certificate is called, and the shape of a Space's name and of its enrolment
  key (`enrolment_key`). The `PackageSignature` and its parser are core;
  verifying one up to the compiled-in Package Roots, with `rustls-webpki`, the
  clock and a debug build's Root from the environment, is the adapter
  `package::chain`. The manifest a Package is kept as on disk and the layout of
  a Package Repository, which the Server and `classisctl` share, are the adapter
  `package::manifest`, with `serde`.
- **`oauth-registration`** — RFC 7591 dynamic client registration and nothing
  more, with no word of Classis in it: a `server` module, the registration
  route over a storage trait the application implements, and a `client` module,
  the one request a host makes.
- **`oauth-token`** — the client-credentials grant of RFC 6749 §4.4 and the
  bearer credential of RFC 6750, likewise with no word of Classis in it:
  `server`, the token route over a storage trait; `client`, the one request a
  host makes; `bearer`, the reading of a presented credential and of the
  `WWW-Authenticate` challenges that refuse one, which the registration route
  and the Server's admission use too; and `secret`, the generator of the 256-bit
  credentials and their SHA-256 hash.
- **`classis-server`** — the Server: the fleet, its Spaces and clients, its
  Configurations, labels, packages and Deployments, the Agent plane and the
  Operator plane.
- **`classis-agent`** — the Client, the program `supervisor`.
- **`classis-tools`** — the operator tool, the one program `classisctl`: its
  `package` commands fetch, pack, hash and sign package artifacts — or sign a
  Package's signing file, or lay out a Package Repository from releases'
  archives and signatures — its `pki` commands make the server CA, the
  certificate the reverse proxy in front of the Server presents, and the package
  signing key.
- **`classis-admin`** — the operator's commands for Spaces and Agents, the
  program `classis-server-cli`, whose only other Classis crate is
  `classis-core` (for the version `--version` reports): `protocol`, the portable
  wire — one bounded JSON object each way per connection, with the socket path
  both ends default to; `spaces` and `agents`, the `Spaces` and `Agents` ports
  those commands ask through, which the Server implements through adapters and
  which must not become the storage interface of a Space enrolment key or of an
  Agent; `cli`, `client` and `render`, the CLI adapter — the arguments, the
  requests, the answers printed, the install command `enrol-command` prints
  against the given or the public URL, and the table of Agents; `server`, the
  socket server that answers one request per connection through the ports, its
  blocking calls off the runtime, admitting a peer by its account. Only `cli`, `client`
  and `server` are Unix.

Inside the Server and the Client the code is ports and adapters: a **core** that
holds the domain and owns its **ports**, **adapters** that bind a port to a
technology, and a **composition root** — `lib.rs`, `main.rs`, and on the Client
`supervisor` and `service::runtime` — that wires the two. Every module's role is
listed in
[`dependency_direction.rs`](../crates/classis-core/tests/dependency_direction.rs),
which fails when a core module names an adapter or a technology, and when a
module has no role.

- **Server stores** — one port per domain in the core module it serves, shaped
  so a database or an object store could implement it, and speaking in domain
  types, never paths:
  `AgentStore` in `agent_store`, which holds each Agent's labels in its record,
  writes a rollout's revisions and assignments as one operation, and answers
  what an assignment pins; `ConfigBackend` under the `ConfigStore` in `configs`;
  `DeploymentBackend` under the `DeploymentStore` in `deployments`;
  `PackageBackend` and `BlobStore` (`blobs`, artifact bytes by SHA-256) under
  the `PackageStore` in `packages`, the bytes in `data_dir` or, with
  `[blobs] store = "s3"`, in one bucket of an S3-compatible store through the
  adapter in `s3`, which bridges the synchronous port onto a runtime of its own
  (`bridge`). With `[packages.repository]` the `PackageStore` holds no backend
  and writes nothing: `PackageStore::from_repository` takes the Packages the
  adapter in `repository` read once, at startup, from a Package Repository in a
  directory, the repository's `RepositoryBlobs` is the `BlobStore` the
  downloads read, and every write is refused naming the repository. The adapter
  reads each manifest through `fs::read_manifest`, the format the filesystem
  package backend writes, with `std::fs` alone, opening only regular files and
  none in a way that waits; a manifest that is not well formed, or names a Blob
  the directory lacks, is set aside with a warning rather than failing the
  startup. A Package that a Deployment holds and the store does not is
  missing: `PackageStore::missing_in` names it, and the rollout is refused;
  `SpaceStore` in `space_store`, under the `Spaces` service in `spaces`, which
  keeps each Space's whole enrolment key; `ClientStore` in `client_store`, which
  holds each client's Space, the SHA-256 of its secret and the SHA-256 and
  expiry of its one active token, and answers which client holds a token.
  The filesystem adapters are in `fs`, which also opens the data directory and
  refuses anything its layout does not name. With
  `[database] store = "postgres"` every port but the blob port has its
  PostgreSQL adapter in `postgres` instead
  (`postgres::agents`, `configs`, `deployments`, `packages`, `spaces`,
  `clients`), each call one transaction; `postgres` holds the
  connection they share — TLS 1.3 on _aws-lc-rs_, a pool on a `bridge` runtime
  of its own, the advisory lock that keeps one Server per database — and applies
  the schema embedded in `postgres::schema` as numbered migrations;
  `postgres::import` is `server migrate-to-postgres`, which copies a `data_dir`
  into the database offline. The
  core's constructors take the ports — `AppState::with_stores`,
  `PackageStore::with_backend`, `PackageOffering::with_deployments`,
  `Spaces::new`, `Enrolment::new` — and `lib.rs` chooses the adapters by
  `[database]` in `Records`, which `AppState::on`, `PackageStore::open_on`,
  `PackageStore::on_repository` — which refuses records that hold an uploaded
  Package — `PackageOffering::on` and `Enrolment::on` take, and wires the
  filesystem adapters in `AppState::new`, `PackageStore::open` and
  `PackageOffering::new`.
  `migrate` is the one module that reads the layout of an older Server, for
  `server migrate`, and nothing in the running Server calls it.
- **Server listeners** — both planes speak plain HTTP behind a reverse proxy
  that terminates TLS: `config` refuses `[tls]`, `[rest.tls]`, `[client_ca]` and
  `[enrolment]` by name, and the peer a request is counted for — by the Operator
  plane's back-off, and by the rate of a request that names no host — is the
  right-most `X-Forwarded-For` entry (the one the proxy writes), else the
  connection's address. `listen` serves both planes on one handle with one drain
  and a connection cap each.
- **Server operator socket** — `admin` binds, on every Unix start, the socket
  `admin_socket` names, `/run/classis/admin.sock` by default, owner-only and
  beside the two planes: it creates missing parents owner-only, does not check
  who else can write an existing directory (the Server targets a pod of its own;
  on a host with other accounts the directory must be closed to them), replaces
  the socket an earlier run left, and the Server exits when the bind fails. A
  Server that does not run as root needs a path its account can write, and two
  Servers must not share a socket.
  `classis-admin`'s socket server admits a peer by the account read from its
  connection (the Server's account, or root) before a byte of its request, and
  retries a failed accept rather than ending.
  `admin::AdminSpaces` implements `classis-admin`'s `Spaces` over the running
  Server's `Enrolment`, asking it for its `Spaces` on every request so the one
  instance's lock orders a key rotation against the registrations in flight; its
  `endpoint` answers with `public_url`, refusing while that key is unset.
- **Server admission** — `transport::admit` is a layer round `/v1/opamp` and the
  package download. It reads the `Authorization: Bearer` credential with
  `oauth-token`'s `bearer`, asks `enrolment::Enrolment` which client holds the
  token's SHA-256 and whether the token has expired, and hands the handlers that
  client's `client_id` as the host the request arrived over. `Enrolment` is the
  adapter that stands behind the registration route, the token route and this
  admission alike: it implements the two crates' storage traits over `Spaces`
  and the `ClientStore`, so a Space's key and a client's secret are judged where
  the records are. It also tracks the WebSocket sessions admitted with each
  token and ends them, with close code 1008, when the token is replaced. The
  Agent plane backs off no address: `transport::log_refusals` around its routes
  only logs the refused enrolments and token requests. The core module
  `throttle` is the Operator plane's per-address back-off. `api::install_router`
  merges the two compiled-in install scripts and a Client archive onto the
  plane outside `admit` — a host with no token yet fetches them; what they hand
  out is bounded by the build, two scripts and the signed package of this
  release or of an older one from `api::OLDEST_INSTALLED_CLIENT` up, so they
  leak nothing of the fleet beyond which of those releases the store holds, and
  every refusal is one identical `404`.
  `agent_rate` holds the token
  buckets that bound how often a host, or a peer address where no host is named,
  is heard; `transport` takes a token for each message before the handler does
  anything else and for each download in the guard — the install routes among
  them, counted by peer address, since no token names a host for them.
- **Security decisions** — each admission and refusal, enrolment, token
  issuance, session end, operator act and package outcome is a `tracing` event
  on the Server's log, which goes to standard error; its `event` field names it
  (`admission.refused`), and what a peer can repeat at will is logged at
  `debug`. The Server keeps no audit record and no port for one.
- **Server ports beyond storage** — `fleet` owns `Clock`, which
  `clock::SystemClock` implements. The `[connection_offer]` and
  `[telemetry_offer]` sections become the fleet's offers in `config`.
- **Server configuration** — `config` builds one TOML document from the
  defaults, `server.toml` when one is read, and the `CLASSIS_SERVER__…`
  variables over it, and deserializes it once, so the environment is checked as
  strictly as the file; `main.rs` reads the process environment and hands the
  variables in.
- **REST views** — what the REST API reads and returns is shaped in `api`, which
  derives its OpenAPI schema; the core's types — among them the fleet view
  `AgentView` — carry no schema, and `api` converts them.
- **Client supervision** — `supervisor::ports` is the Port a Plugin implements,
  and `shutdown` the handle every task stops on; the Plugins and the process
  runner are its adapters. How a `[[supervisor]]` block is read — its plugin,
  program, Agent type and timings — is `supervisor::block`, and what a
  Server-delivered block may bring is `supervisor::delivered`; the registry of
  Plugins stays in `supervisor`, which knows the kinds and hands them to both,
  and which hands `delivered` the Supervisors' root as an absolute path too.
  When a failed process is started again or held is `supervisor::restart`'s
  decision; the runner reads the clock and starts it. Who starts the program is
  the runner's `Spawner`: the Client itself, or the second service, `supervisor
  run --agents`, through `supervisor::channel`, which holds the private
  protocol, the service and the Client's end of its socket — on Windows of its
  named pipe, in `supervisor::channel::windows`, which runs each program in a
  job object. The Windows system calls neither the standard library nor a
  dependency offers — the SIDs, the pipe's security descriptor and its two ends'
  identities, the job objects — are declared in `win32`. The registry hands
  every plugin the one `Spawner` of the run, which `service::runtime` chooses
  once from the Client's command line — the unit `service install
  --process-account` writes names the second service's socket there — and hands
  `build_engine`. The Engine keeps that registry behind the port
  `PluginRegistry` of `supervisor::ports`, so a Supervisor a Supervisor-set
  apply starts later starts its program the same way, and a Supervisor it purges
  has the same `Spawner` remove first what its programs wrote under their own
  account, in the directory the purge first moved aside to a name no Supervisor
  carries. What the Client changes where the process account writes, it reaches
  through `storage::handle`, one directory handle at a time from a root of its
  own — the state directory, the Supervisors' root, a Supervisor's directory —
  beneath which no link is followed. On Windows that is `win32::files`, which
  sets a DACL on one handle at a time and walks a tree itself, never into a
  link, with the ACE inheritance rules in `win32::acl`; the install's hand-over
  and its take-over of the data root walk the same way. `supervisor::agent`, an
  Agent's decisions, names three more ports there: `AgentStorage`, which
  `storage::Storage` implements on the state directory, `HighWaterMarks`, which
  `storage::HighWaterFile` implements on `state_dir` and every Supervisor of the
  Client shares, and `HostFacts`, which `host::SystemHost` implements from the
  platform. It answers each Server message in `handle` and leaves three channels
  and its description each to a submodule: `packages`, `remote_config`,
  `connection_settings`, and `description`, what the Agent reports about itself.
  `storage`, `enrolment`, `reset`, `connection`, `tls`, the staging in
  `service::layout` and the re-owning in `service::run_as` reach the state
  directory and the layout root through the adapter `nofollow`: a directory held
  open without following a link at its name, read from and written to by name,
  each file written whole and renamed into place, because a privileged install
  works in directories the service's account owns.
- **Client configuration** — `config` is what `supervisor.toml` may say and the
  rules it must meet;
  `config_file` reads it from disk, makes its directories absolute, finds the
  identity the state directory holds, and redacts the text the Client reports as
  its effective configuration.
- **Client enrolment** — `enrolment` is `supervisor enrol <base-url> <key>`: it
  registers the host with `oauth-registration`'s client, asks for its first
  token with `oauth-token`'s, writes `state.json` once, owner-only, in the state
  directory, and, where the service is registered for that directory, hands the
  file to the service's account, lets the service start at boot and starts it;
  it also rewrites `access_token` there when the Server has refused the token.
  `reset` is `supervisor reset`: local, never contacting the Server, it
  deletes the state directory. Both reach the machine's service manager through
  the `ServiceHost` trait of `enrolment`, which a test replaces. `credentials`
  is the value the rest of the Client carries, the five fields of `state.json`;
  `service::runtime` reads it before a run starts and refuses a host that has
  none.
- **Client connection** — `tls` decides which CA is in force — the one trust
  anchor `[tls] ca_file` replaces the system's trust store with — and
  `transport` describes the upstream `Connection` from `supervisor.toml` and
  `state.json`, with the token as its `Authorization` header, and runs the
  Engine over it; a
  refusal that carries `error="invalid_token"` ends the run and `enrolment`
  asks for a new token. The settings verification in `connection` and the
  Supervisor Endpoint use the same `opamp` building blocks.
  `packages` downloads from the Server's own origin with the same token, and
  `telemetry` sends it only to a destination of that origin.
- **Client engine** — `engine` routes the Server's replies to the Agents over
  one connection.
  The transports, telemetry and the service runtime are adapters around it.
- **Client service** — `service::manager` registers, starts, stops and
  deregisters the Client's service and, where a process account is named, the
  second service `<PRODUCT_NAME>-agents` beside it, and writes both systemd
  units itself. `service::run_as` decides and checks the Client's account and
  the process account, and hands the roots over, leaving what the process
  account owns. On Windows `service::windows_config` sets the SCM's accounts,
  recovery actions and required privileges, `service::windows_rights` restricts
  the data root, `service::run_as` also grants the process account its share of
  the layout and withdraws a former account's grants, and `service::withdrawal`
  keeps the record of what an install left to finish — the former accounts to
  withdraw and the services to start again — under
  `HKLM\SOFTWARE\<PRODUCT_NAME>\WithdrawalPending`; the install lock that
  serialises `service install`, `uninstall`, `start` and `stop` is in `win32`.
- **Client self-update** — `update` is the Client updating itself. It owns the
  port `SelfUpdater` and `SelfUpdate`, the state the Engine keeps about it:
  armed or not, probation committed, restart due. `update::installer` implements
  the port on the version directories and holds the start-up check of the
  process that follows an install.

## How it runs

The few paths worth following end to end, such as a request, a job, or a build,
and where state lives between them. Only what a newcomer would otherwise
reconstruct from code.

**A Configuration reaches an Agent.** An operator saves a Configuration through
`api`, puts it into a Deployment in `deployments`, and rolls the Deployment out;
`fleet` replaces the assignment of every Agent the Deployment's Selector claims
with one release — the Package for its type and every Configuration that fits
its type, pinned by revision hash in `configs` — composes each Agent's
configuration and pushes the offer over the Agent's WebSocket, or answers the
next poll with it. On the Client, `engine` routes the offer to the Agent's
Supervisor, which writes the entries into the Supervisor's `config/` directory
and restarts its process; the Agent reports `APPLIED` or `FAILED` with the
reason, and the Server stops offering once the reported hash matches. A
Configuration typed for the Client itself carries `[[supervisor]]` blocks, which
`reconfigure` checks and writes into `supervisor.toml` before it starts or stops
anything.

**An Agent is placed under its Host.** Each Agent record names the Host it last
arrived over: the `client_id` of the client whose token admitted the report,
which the Server takes from the token and never from the report. `fleet`
derives from it, per Agent, what its effective description adds to its report:
the labels of its Client Agent — the Agent reporting `supervisor.kind.*` among
the Agents of the same Host. It keeps that placement per Host and places a
Host's Agents again when a report, a label or a forget changes it, so every
Selector match reads the same description without a fleet-wide pass. An
attribute an Agent reports under the Server's own `fleet.` prefix selects
nothing and is listed as ignored. The one such attribute the Server sets is
`fleet.space`, the Space of the Host, which admission names beside the client
and the Agent record keeps. A report whose `instance_uid` is recorded
under another client is refused, and one client owns at most 256
`instance_uid`s.

**A package reaches an Agent.** An operator uploads an artifact into `packages`
and signs its entry there with the release's `.sig` — `packages` refuses a
signature that does not verify up to the compiled-in Package Roots, through the
adapter `config::RootsVerifier` — then puts the Package into a Deployment with a
Selector and releases it, together with the Configurations the Deployment holds.
The Agent is offered the package with its entry's signature; the Client
downloads it from its own Server's origin and nowhere else, and `api` serves it
only when `fleet` finds it offered to an Agent of the host whose token admitted
the request, by the test `packages` shares with the offer. The Client checks
hash and signature in `packages`, and the Supervisor swaps the program, keeps
the previous one for its grace period and rolls back if the new one does not
stay up. The Client's own package goes through `update` instead: a version
directory beside the running one, a self-check, the `current` pointer moved, and
a restart on probation that commits or rolls back. On a Server with
`[packages.repository]`, no operator uploads or signs anything: `repository`
reads the Packages, their signatures inside, from the directory once at
startup, `packages` checks every signature as for an upload, and the downloads
are read from the directory.

**A host joins and stays.** A Space in `spaces` has one enrolment key,
`cle1_<space>_<secret>`, kept whole in the store so it can be read again.
`space delete` removes a Space only while no client names it, under the
rotation lock so that no registration lands in between, and its Space
Deployment with it; `--revoke-hosts` first revokes, under that same lock, every
client that names it, and forgets every Agent of the Space.
`service install` registers the Client's service and starts nothing. `enrolment`
on the host posts to `/v1/enrol` with the key as the bearer credential
(RFC 7591); `Enrolment` on the Server judges the key against the Space's
current one — and again when the client is stored, so a rotation between the two
steps refuses — and stores a client with its Space and the SHA-256 of its
secret. The answer carries the `client_id`, the `client_secret` and the Space.
The host then posts to `/v1/token` with those as HTTP Basic credentials
(RFC 6749 §4.4); the Server stores the SHA-256 of a new opaque token and its
expiry on the client's record, which overwrites the token before it, so that
one is revoked and the WebSocket sessions admitted with it end. `enrolment`
writes `state.json` and starts the service. From then on every OpAMP exchange
and every download carries the token, and `transport::admit` finds its client by
the hash. Only a refusal with `error="invalid_token"` makes the Client post to
`/v1/token` again with its client secret; it never renews ahead of time.
`supervisor reset` deletes the host's state directory and does not contact the
Server, which keeps the client's record. Only `agent revoke` deletes it:
`Enrolment::revoke` removes the client, so neither its token nor its secret
admits it, and ends its sessions as a replaced token does; then
`AppState::forget_host` remembers the host as revoked and forgets every Agent
that arrived over it, so a report admitted before the revocation, over plain
HTTP or as a WebSocket frame already read, is refused under the fleet lock
instead of bringing an Agent back.

**A Supervisor starts its program.** Without a process account the runner starts
the Managed Process, its version probe and a package's preflight as the Client.
Where `service install --process-account` registered one, the Client's command
line carries `--agents-socket` and the process account's uid (on Windows its
SID), and `service::runtime` hands every Supervisor the `Spawner::Channel` of
`supervisor::process`, over the `Channel` of `supervisor::channel`, instead:
each start, signal, stop and purge is a request to the second service,
`supervisor run --agents`, the same program from the same `current` under the
process account, which streams the program's output and exit back. The second
service admits one connection at a time, from the Client's account alone by the
peer's credentials or the pipe client's token, and stops every program it
started — by process group on Unix, by job object on Windows — when that
connection closes. Before it writes anything, the Client accepts the connection
only from the process the service manager runs as the second service, which
`service::manager::agents_process` asks of systemd or the SCM. Both ends refuse
a peer of another build, and the one that `current` no longer names exits so its
service manager starts it from the new version. While the second service is
away, a delivered package is staged and waits, and the Supervisor retries with
backoff.

**Where state lives.** The Server keeps all of its state under one `data_dir`,
one directory per domain and owner-only: `configurations/`, `deployments/`,
`packages/` (metadata) and `blobs/` (the artifacts, named by SHA-256, unless a
bucket keeps them), `agents/` (each Agent's record, its labels inside),
`spaces/` (each Space with its enrolment key) and `clients/` (each client with
its Space, the SHA-256 of its secret and the SHA-256 and expiry of its one
active token).
With `[database] store = "postgres"` the records are rows of one PostgreSQL
database instead, and `data_dir` keeps only `blobs/`, with the filesystem blob
store. With `[packages.repository]` the Packages and their artifacts are the
Package Repository's, a directory the Server reads once at startup and never
writes, and `packages/` and `blobs/` hold nothing. The Server
still loads every record at startup and answers from memory. A restart restores
the fleet from them and shows each Agent disconnected until it reports; an
installation an older Server wrote is moved there once by `server migrate`. The
Client keeps its state under `state_dir`: `state.json`, the host's identity and
credentials, the connection settings the Server offered, and per Supervisor a
directory with
`config/` and `program/`. An installed Client runs from `versions/<version>/`
through the `current` pointer.

## Key decisions

The choices that shape the system, one line each, as they hold today. A change
that alters one edits its line here ([`AGENTS.md`
§3](../AGENTS.md#3-decisions)).

### Shape

- Eight crates in one Cargo workspace on tokio and axum: `opamp` (the whole
  OpAMP layer, publishable, reading WebSocket frames itself), `classis-core`,
  `classis-server`, `classis-agent`, `classis-tools`, `classis-admin`, and the
  standalone `oauth-token` and `oauth-registration`, with no word of Classis in
  them. Configuration is TOML, and the Server's may also come from its
  environment.
- Ports and adapters: every dependency points at the core, decided by the
  `dependency_direction` test.
- The protocol is pinned to a released OpAMP Baseline, compiled from the
  vendored schema, and checked against opamp-go.
- `Cargo.toml` decides the product's version; the internal crate's build stamps
  it with git's provenance. The product is named Classis in every name it gives
  itself.
- The Client is built for Linux and Windows, the Server and `classisctl` for
  Linux; no program of the product is built for macOS.

### Transport and admission

- The Server serves the Agent plane and the Operator plane in plain HTTP behind
  a TLS-terminating reverse proxy, and counts the peer by `X-Forwarded-For`.
  Connections, bodies and messages are bounded, and Agents are rate-limited.
  Failed sign-ins back an address off on the Operator plane alone, whose Basic
  password can be one a person chose: every credential of the Agent plane is
  256 random bits, which no back-off protects further, and a back-off by
  address would lock out every host behind the same proxy or NAT.
- The Agent plane is served at the root, or under `base_path` when the proxy
  publishes it under a path, and every offered `download_url` starts with it;
  the Operator plane is never moved.
- A host enrols with its Space's reusable enrolment key (RFC 7591, at
  `/v1/enrol`), obtains an opaque access token with the client-credentials
  grant (at `/v1/token`), and authenticates OpAMP and package downloads with
  that bearer token; nothing admits an Agent without one. The Server keeps
  only hashes of client secrets and tokens. It keeps each Space's enrolment key
  whole, so that the enrol command can be printed again later; a stored Space
  is therefore a secret, held in owner-only files or behind the database's
  own access control. The CLI rotates the key, and removes it only with its
  Space, once no host is enrolled there or it has revoked them.
- A host with no token yet installs the Client from the Server itself: two
  compiled-in install scripts and a signed `supervisor` archive, this build's
  or, with `enrol-command --version`, an older release from `0.5.0` up, on the
  Agent plane outside bearer admission and rate-limited by peer address, what
  they serve bounded by the build.
- There are no client certificates: `[tls]`, `[rest.tls]`, `[client_ca]` and
  `[enrolment]` are refused at startup.
- The Client speaks TLS 1.3 alone and plaintext only to the loopback; a
  connection-settings offer never moves it to plaintext.
- The Operator plane requires `[rest.auth]` beyond the loopback, and answers
  liveness and readiness without credentials.
- Every security decision is a structured log event; there is no audit record.
  Secrets held in memory are wiped with `zeroize`.

### Client

- One program, `supervisor`, whose compiled-in kinds each own one directory and
  run only a program installed there. Every Client connects to the Server
  directly: there is no Gateway Mode.
- An Agent's type is its Supervisor's; a Managed Process states only its own
  `service.*` attributes. Each Agent sends its own telemetry over OTLP/HTTP to
  the destinations the Server names.
- Managed Processes run under a process account, started by a second service
  that runs under it.
- The Client installs itself as a native service (systemd, SCM) from a versioned
  layout (`versions/<version>/` and `current`; programs under `/opt` on Linux),
  takes the fleet's files it finds beside its program, and ships as `.tar.gz`
  archives and native installers. The Linux packages run it under its own
  account.
- No privileged install step follows a link the service's account placed, and a
  repack follows no link out of its tree.
- The Client updates itself only from a signed package, as its own Agent under
  its own type, staged beside the running version and restarted by the service
  manager.

### Packages and rollout

- A Package is one release of an Agent type at a SemVer version, never installed
  below the highest version that type has had on the host.
- Every Package entry carries its own signature, accepted only when a Package
  Signer issued by the compiled-in Package Root signed it. Every artifact is
  uploaded to the Server, or read from the Package Repository another party
  writes and the Server only reads, and downloaded only from the Server's
  origin; `package sign` signs a signing file's hashes without the artifacts.
- A Deployment carries Packages and Configurations and is the one thing rolled
  out. A rollout is an explicit act per Agent that pins what it releases;
  nothing an assignment pins can be deleted. A Configuration is named content
  for one Agent type, targeted by Selector.
- Each Space has a Space Deployment, created with the Space and aimed at the
  `fleet.space` the Server sets on its Agents; the Server keeps its Selector
  and puts the newest Packages of the Package Repository into it at startup,
  and the operator changes only its Configurations.
- The Server keeps a persisted record per Agent, derives its status, labels it,
  and forgets it only on request. An Agent's effective description takes its
  Client Agent's labels.

### State and operation

- The Server's state lives under one `data_dir`, one store per domain behind a
  port; artifacts are kept by SHA-256. Records may live in PostgreSQL instead
  (the Server waits for the database and its lock at startup and exits when it
  loses the lock), artifact bytes in an S3-compatible bucket, and the Packages
  in a Package Repository, a directory another party writes and the Server
  reads once at startup: a manifest that is not well formed is set aside, and a
  Package that a Deployment holds and the directory does not is missing, not
  deleted. An old layout is moved by the offline `server migrate`.
- OpenAPI describes the REST API in code. The Server serves neither the schema
  nor a UI.
- `classisctl` is the operator's program for packages and for the server CA and
  the certificate the reverse proxy presents; `classis-server-cli` is the operator's
  program for Spaces and Agents, answered over the Server's always-on local
  admin socket, `admin_socket`, default `/run/classis/admin.sock`. Its
  `enrol-command` prints a host's install-and-enrol one-liner against `--url`
  or `public_url`, refusing while both are unset, for the Server's own Client
  release or the one `--version` names; `agent update` is the
  per-Agent rollout through the Agent's Space Deployment, and names no
  Deployment to the operator; `agent revoke` revokes the host an Agent arrived
  over, since a credential proves a host and never one Agent, and forgets every
  Agent of that host.

### Release and repository

- The release run signs every entry of the Client's own package with a key only
  a reviewed `v<version>` tag reaches. Every release asset carries a
  build-provenance attestation, and every program a CycloneDX SBOM.
- The Server ships as a container image built from its attested release binary,
  carrying `classis-server-cli` beside it on Linux. A second image,
  `classis-packages`, holds a Package Repository at `/repository` with the
  Client's Package of the release and of the one before it, laid out once by
  `classisctl package repository` after every signature verified up to the
  Package Roots; a deployment copies it into a directory the Server reads, and
  nothing writes a repository at run time.
- The Linux Client and `classisctl`, which run on the operator's hosts, are
  built natively per architecture in an AlmaLinux 8 container pinned by digest,
  so they need glibc 2.28 (RHEL 8) at most; the Server and `classis-server-cli`
  are built on the runner and ship in an image that brings its own glibc. Every
  pull request and release installs the Client built that way on each Linux OS
  version of the support matrix, in a container booting systemd.
- Every GitHub Action is pinned to a commit SHA, and Renovate keeps it and every
  Cargo dependency current.
- The Dev Container mounts no host Docker socket, and its Features are locked.
