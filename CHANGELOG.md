# Changelog

Operator-facing changes to the Server and the Client — what a running deployment
has to be told about, in particular anything that must be edited or moved before
an upgrade. This file says only what to do.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). A
version is the one `[workspace.package] version` in `Cargo.toml` names, whose
`v<version>` tag a person pushes to release it. A section carries a date once
its tag exists.

## [Unreleased]

### Changed

- **The Agent plane puts no address in back-off.** A refused enrolment, token
  request, OpAMP request or download no longer counts against the peer's
  address, and no request of the Agent plane is answered `429` for earlier
  refusals: hosts behind one proxy or one NAT are no longer locked out together
  by a few refused ones. `[admission_throttle]` keeps its name and keys and now
  bounds failed sign-ins on the Operator plane alone; nothing has to be edited.
  A `429` to an enrolment or an OpAMP connection now comes from a proxy in front
  of the Server.

## [0.7.0]

### Added

- **`classis-server-cli agent revoke <agent-id>`** — revokes the host the Agent
  runs on: the Server deletes the host's client, so its access token and its
  client credentials admit nothing, ends its WebSocket sessions, and forgets
  every Agent of that host. Nothing happens on the machine; stop the Client
  there, or it keeps asking for a token and being refused.
- **`classis-server-cli space delete <name> [--revoke-hosts]`** — deletes a
  Space, its enrolment key and its Space Deployment together, and frees its
  name. It is refused while a host is enrolled in the Space; `--revoke-hosts`
  revokes each of them first and forgets every Agent of the Space.
- **`classis-server-cli enrol-command --version <release>`** — the printed
  command installs that release of the Client in place of the Server's own, so
  a host can start one release behind and test the update. The Server installs
  its own release and any from `0.5.0` up to it that its store holds signed;
  the command refuses any other. The release reaches the scripts as
  `--version` of `install.sh` and `-Version` of `install.ps1`, which fetch it
  from `/v1/install/{os}/{arch}/{version}`; without it nothing changes.

### Changed

- **`classis-server-cli agent list` shows the host's name** — the HOST column
  is the `host.name` the Agent reports, `-` when it reports none, and the host's
  `client_id`, which HOST used to show, moves to the new CLIENT column: the
  Agents that share a CLIENT run on the same host. In `--json`, the field
  `host` is renamed `client_id` and the new field `hostname` holds the name,
  `null` when there is none: a script that read `host` reads `client_id` now.

### Removed

- **The bundled UI and API documentation endpoints.** The Operator
  plane no longer serves `/`, `/ui.css`, `/ui-carbon.css`, `/ui-quiet.css`,
  `/shiki.js`, `/api/v1/docs`, `/api/v1/docs/redoc.js` or `/api/v1/openapi.json`.
  These paths return `404`. Use `classis-server-cli` to manage Spaces and list
  or update Agents. The fleet REST endpoints and `[rest.auth]` are unchanged.

### Fixed

- **The Linux Client and `classisctl` run on RHEL 8 and every later Linux
  version of the support matrix.** Up to 0.6.0 they needed glibc 2.39 and did
  not start on RHEL 8 and 9, Debian 12 or SLES 15 SP7 (`version 'GLIBC_2.32'
  not found`). They are now built against glibc 2.28. The supported Linux
  versions are RHEL 8, 9 and 10, Debian 12 and 13, SLES 15 SP7 and 16, and
  Ubuntu 24.04 and 26.04, on `amd64` and `arm64`
  ([Supported operating systems](docs/manual/client.md#supported-operating-systems)).
  A host where the install failed needs nothing removed first: run the
  `install.sh` one-liner again.

## [0.6.0]

### Added

- **`classis-server-cli enrol-command --url <base>`** — prints the install
  command against the given base URL in place of `public_url`, for hosts that
  reach the Server through different proxies. The URL is held to the rules of
  `public_url`. `enrol-command` now refuses only when both are missing.
- **Space Deployments** — `space create` also creates the Deployment
  `space-<space>`, aimed at the new attribute `fleet.space`, which the Server
  sets on every Agent to the Space of its host. The Server keeps its Selector
  and, with a Package Repository, puts the newest Package of each Agent type
  into it at each start, releasing nothing; it chooses only a release whose
  entries are all signed. REST refuses a write to its
  Selector or its Packages and its deletion with `409`; the UI shows them
  read-only. The prefix `space-` is refused to other Deployments (`400`).
- **`classis-server-cli agent list [--space <name>] [--json]` and
  `agent update <agent-id> | --space <name>`** — list the Agents with their
  type, Space, version, health, available update and a note for a Package that
  left the repository, and give one Agent, or each Agent of a Space, the update
  of its Space Deployment. The REST view of an Agent gains `space` and
  `assigned_package_missing`. The socket's answers may now hold 64 MiB.
- **PostgreSQL schema step 2** adds `agents.space` and
  `deployments.managed`; the Server applies it at startup. A Server older than
  0.6.0 does not start on the schema it leaves.

## [0.5.0]

### Added

- **`server.toml` section `[packages.repository]`, key `path`** — the Server
  reads its Packages once, at startup, from a Package Repository in that
  directory (`packages/<agent_type>@<version>.json` and `blobs/<sha256>`) and
  writes none to it; every REST write or delete of a Package, an entry or a
  signature then gets `409`. Optional; without it nothing changes. It stops the
  start beside `[blobs]`, without `path`, on a directory that does not exist,
  and beside records that hold an uploaded Package. **Before switching a Server
  with uploaded Packages to it:** move them into the repository and out of the
  records, as the Server manual's "Moving uploaded Packages into a Package
  Repository" says.
- **A Deployment's view gives each Package an `availability`**, `present` or
  `absent`. `absent` is a Package the Package Repository the Server started on
  does not hold; a rollout of that Deployment is refused with `409`.
- **The `classis-packages` image**,
  `ghcr.io/neteye-platform/classis-packages:<version>`, released and attested
  beside the Server's. It holds a Package Repository at `/repository` with the
  Client's Package of the release and of the one before it; an init container
  copies it with `cp -R /repository/. <dir>/` into the directory
  `[packages.repository] path` names. The Server manual's "The Packages' image"
  gives its contract.

### Removed

- **Support for macOS.** No release carries a macOS build of the Client or of
  `classisctl`. The Server no longer reads the platform spellings `macos` and
  `osx` as `darwin`, and the upload form no longer fills in a macOS platform
  from a file name. `classisctl package fetch` no longer offers or accepts a
  `darwin` archive, a Collector's included. A delivered block's `env` may now
  set a `DYLD_*` variable where `delivered_env` allows it, since no Client runs
  where one is read.

## [0.4.0]

### Added

- **The Server can be published under a path.** `base_path` in `server.toml`,
  such as `"/classis"`, makes the Agent plane answer under that path and offer
  its package downloads under it, for a reverse proxy that forwards the path as
  it is. Point the Agents at `wss://<host>/classis/v1/opamp` and enrol hosts
  against `https://<host>/classis` (`supervisor enrol <base-url> <key>`): the
  root answers `404`. `public_url`, when set along with it, must have that same
  path, or the Server refuses to start. Nothing changes while it is empty, and
  the Operator plane does not move.

## [0.3.0]

### Added

- **`classis-server-cli`, the operator's commands for Spaces**, which the Server
  answers over a local Unix socket: `space create`, `space list` and
  `space rotate-key`, and `enrol-command`, which prints the one command that
  installs a host and enrols it (against `public_url`; it refuses while that key
  is unset). `--version` prints this build's version with no Server in front of
  it. The Server binds that socket on every start, at the new `server.toml` key
  `admin_socket`, default `/run/classis/admin.sock`. **Before upgrading:** where
  the Server does not run as root, set `admin_socket` to a path its account can
  write or provision that directory, or the Server exits at startup naming the
  socket. `classis-server-cli` ships inside the Server's image on Linux
  (`/usr/local/bin/classis-server-cli`, run with `docker exec`); it is in no release
  asset.
- **`server.toml` key `public_url`** — the base URL hosts reach the Server at
  through its proxy, which `enrol-command` prints its install command against.
  Optional; without it that command refuses, as the Server never guesses its own
  public address. `https://` anywhere, `http://` only to a loopback IP
  literal; a reverse-proxy path prefix is kept, user, password, query and
  fragment refused. The Server still speaks plain HTTP; its proxy terminates
  TLS.
- **A host can install the Client from a URL.** On the Agent plane, outside
  bearer admission, the Server serves `GET /v1/install.sh` and `/v1/install.ps1`
  (compiled-in scripts) and `GET /v1/install/{os}/{arch}` — the Client archive of
  the release this Server is built from, served only when that signed `supervisor`
  package is in the store. **Before bootstrapping a host this way:** upload this
  release's Client archive and its verified `.sig` to
  `supervisor@<server-version>`, or the archive route answers `404`. A Windows
  Server 2019 host installs over TLS 1.2, as its TLS stack has no TLS 1.3, so
  the proxy must accept TLS 1.2 on the Server's hostname; every other host
  installs over TLS 1.3.

### Changed

- **The Client's `wss://` connection trusts the operating system's trust store,
  as its `https://` requests already did**, instead of the web roots compiled
  into it. A proxy whose certificate comes from a CA the host already trusts, a
  private one included, now works for `enrol` and for the connection that
  follows it with no `[tls] ca_file`; a host that relied on the compiled-in
  roots needs its operating system to trust that CA. `ca_file` still replaces
  the store.
- **A host is admitted by a bearer access token, not a client certificate**.
  A host enrols with the enrolment key of its Space
  (`supervisor enrol <base-url> <key>`), which writes `state.json` in its state
  directory and starts its service; every OpAMP exchange and package download
  then carries the token. Nothing is migrated: a host enrolled under the old
  model is enrolled again, and no old certificate or key is read.
  `service install` registers the service but starts nothing, and a Client
  without `state.json` refuses to start. New `server.toml` key:
  `token_lifetime_secs` (default `0`, a token never expires). New
  `supervisor reset [--force] [--keep-cache]` deletes a host's state
  directory locally.
- **The Client's default endpoint is the Server it enrolled at**: `/v1/opamp`
  beneath the base URL in `state.json`, over `wss://` (`ws://` for a loopback
  `http://` base). `endpoint` is set only where OpAMP is served elsewhere; set
  to a plaintext URL on a host enrolled over `https://`, `enrol` refuses it
  before registering, and a host other than the enrolment Server's is warned
  about. The MSI no longer prefills the endpoint.

### Removed

- **Client certificates and everything built on them**: the client and
  bootstrap CAs, the CSR flow, certificate renewal, bootstrap certificates and
  their PKCS#12 files, the enrolment window and its approval, the certificate
  register and the revocation list, the Hosts and `/api/v1/hosts`, the
  `fleet.host.*` values Selectors could match, and the `classisctl pki`
  commands that made the two CAs. `[client_ca]` and `[enrolment]` in
  `server.toml` are refused at startup, naming the section.
- **Gateway Mode**, with its package cache and its bindings.
- **`server.toml.fragment` and `--server-path` of `classisctl pki init`**: the
  Server holds no certificate. `--server-dir` receives the certificate and key
  of the reverse proxy in front of it.

## [0.2.0]

### Added

- **Each release signs the Client's archives**. Beside every
  `supervisor_<version>_<os>_<arch>.tar.gz` the release carries its `.sig`: the
  certificate of the release's Package Signer and its signature, which the
  Server and every Client verify up to the Package Roots compiled into them,
  with nothing to configure. Upload each archive with the signature its `.sig`
  holds; the release notes give the commands.
- **The Server can refuse a Package Signer.**
  `[packages] revoked_signers` in `server.toml` lists signers by the SHA-256 of
  their certificate. The Server refuses their signatures on upload and offers
  nobody the entries they signed, until another signer signs them again.
  Nothing changes while the list is empty; a change takes effect on restart, and
  Clients are not told.
- **A release starts from a pushed tag, `v<version>`.** The `Release` workflow
  no longer creates the tag, and a run started by hand is a dry run. The tag is
  `v` followed by the version, `v0.2.0` for this release; a build recognises a
  release by it.

### Changed

- **Package signatures are verified up to the Package Roots compiled into the
  Client and the Server**. A signature is now the certificate of a Package
  Signer that a compiled-in Package Root issued, and that signer's Ed25519
  signature over the same statement as before, in one DER value. The REST API
  (`PUT …/entries/{os}/{arch}/signature`, `{"signature": "<hex>"}`) and a
  release's `.sig` carry it as lowercase hex. Nothing is configured on either
  side.
  - **A signature made with a key of your own is refused**, by the Server and by
    every Client: one from `classisctl package sign`, by hand or through the
    signing file. Today the release's Package Signer is the only one, so only
    the Client's own Package can be delivered; `otelcol`, other third-party
    Packages and builds of your own cannot, until Package Signers exist for
    them. `classisctl package keygen`, `sign` and `public-key`, the signing file
    and the package key `pki init` writes remain for now; what they make is
    refused.
  - **The Server refuses a signature that does not verify** with `400`, naming
    the step that failed, and stores nothing. At startup it sets aside every
    stored signature that does not verify, one whose Package Signer has expired
    among them, with a warning naming the entry: the entry is offered to nobody,
    and the signature stays in the store.
  - **`signature_state` is `valid` or `missing`.**
  - **The Packages tab takes the hex of a release's `.sig`** for each entry. It
    no longer offers or imports a signing file.
- **Every Client takes packages**. Every Supervisor declares `AcceptsPackages`,
  and the Client's own Agent does while `[packages] self_update` consents, which
  is unchanged. No setting turns packages off.

### Removed

- **The Server's audit record.** The Server no longer writes the hash-chained
  record under `<data_dir>/audit`; every security decision is now one structured
  event on its log output, standard error. Keep the log with whatever runs the
  Server; the refusals a peer can repeat at will are logged at `debug`, shown
  with `RUST_LOG=info,classis_server=debug`.
- **`[audit]` in `server.toml`** is refused at startup as an unknown key, like
  any other.
- **`server audit-verify`** is gone.
- **`[packages] verification_key`**, in `supervisor.toml` and in
  `server.toml`. Either is refused at startup as an unknown key, like any
  other; the `[packages]` section of `server.toml` stays, for
  `revoked_signers`. The install no longer asks for a package key nor reads
  `package-signing-key.pub`, and the
  `supervisor.toml.fragment` of `pki init` names none.

### Fixed

- **Lifting the revocation of a bootstrap certificate never hands out its
  PKCS#12 file again.** When its revocation could not remove the file, the lift
  removes it first; while that fails, and on a Server without `[enrolment]`,
  the lift is answered `500` and the revocation stays.
- **`500` on approving an enrolment request** now means approved and not
  persisted: the certificate is signed and recorded, and its host collects it.
  A restart may list the request again; do not approve it twice.
- **Closing an enrolment window that is not open** is answered `204` and logs
  no event; a close that could not be persisted is persisted by the next one.
- **Approved and rejected requests no longer count** toward the queue's 1024
  places or toward `max_pending_per_bootstrap`.
- **Opening a window that has run out starts a new one**: the requests of the
  old window expire with it instead of carrying over.
