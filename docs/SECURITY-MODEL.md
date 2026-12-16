# Security model

How Classis and this repository are secured: the Dev Container the agents
run in, what the repository does about secrets, how the workflows pin their
actions, the trust model of a fleet, and which releases receive fixes. To report
a vulnerability, follow [`SECURITY.md`](../SECURITY.md).

## Dev Container & agent execution

Classis runs coding agents inside the Dev Container defined in
[`.devcontainer/devcontainer.json`](../.devcontainer/devcontainer.json). Three
properties shape its security posture:

- **The Dev Container has no access to the host container engine.** The host
  Docker or Podman socket is **not** mounted into the container, so code or
  agents running inside cannot control the host engine. Host containers are
  managed from a host-side VS Code extension (see the README), which keeps that
  capability outside the container's reach. The container is still not a strong
  security boundary, so run only agents and code you trust in it.
- **Nothing leaves the machine without a human.** The agent commits on a branch
  on its own. A push, a `gh` action, and any command that rewrites or discards
  history wait for an explicit instruction ([`AGENTS.md`
  §6](../AGENTS.md#6-project-rules)). That rule is documentation: no file in the
  repository can stop an agent from running `git push`, and a gate in one
  agent's own configuration would hold for that agent only, so none is used.
  Authentication uses the web flow of `gh` with no stored tokens. Two halves
  hold for every agent and every human, because they are the repository's own
  git hooks ([`.githooks/`](../.githooks/), enabled by the Dev Container): no
  commit on `main`, and no push while the checks are red. Each is bypassable
  with `--no-verify`, which is a deliberate act, not a default.
- **The specification changes only by human decision.** A change to
  [`docs/SPECIFICATION.md`](SPECIFICATION.md) is a decision rather than an edit
  ([`AGENTS.md` §3](../AGENTS.md#3-decisions)). The gate is the approving review
  that the ruleset on `main` requires of every pull request (see [**Repository
  settings**](../README.md#repository-settings)). It does not stop the edit; it
  routes it to a human before it reaches `main`, and it holds for every agent
  alike. It is not specific to these files: any reviewer with write access
  satisfies it, so whether a change to the specification is the decision of the
  right human is review only.

## Secrets

The rule is in [`AGENTS.md` §7](../AGENTS.md#7-secrets), and that wording
governs: a secret never enters a tracked file, a commit message, a log, or CI
output, and one that reaches git is rotated rather than deleted from the tip of
a branch. Rotation first, history rewriting only as cleanup, as [GitHub's own
guidance](https://docs.github.com/en/authentication/keeping-your-account-secure/removing-sensitive-data-from-a-repository)
puts it. This section records what the repository's own configuration does about
it, which is less than the rule asks.

Two mechanisms keep environment files out of the way.
[`.gitignore`](../.gitignore) leaves `.env*` untracked in every directory, with
a secrets-free `.env.example` as the one tracked exception.
[`.claude/settings.json`](../.claude/settings.json) denies Claude Code read
access to the same pattern, so their contents cannot reach the agent's context
and from there a file, a commit message, or a log.

Three limits are worth knowing. The deny pattern also covers a tracked
`.env.example`, whose shape an agent is told rather than shown. It is a
permission rule on one agent's file-reading tool, not a sandbox, and it reaches
no other agent; for an agent without an equivalent mechanism the rule is
documentation only, as with the git rules above. And the two together are not
enforcement of the rule: they close one path for one agent. A secret that
arrives by any other path (typed into a commit message, echoed by a workflow
step, pasted into a document) is caught by review or by GitHub's [secret
scanning with push
protection](https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning),
which is a repository setting (see [**Repository
settings**](../README.md#repository-settings)) and does nothing until a
maintainer enables it. The organisation's shared checks scan for secrets too:
gitleaks and `detect-private-key` in the pre-commit run, and the secret rules of
Trivy and Semgrep on every pull request. They match known patterns; a secret in
no pattern's shape passes them.

One secret is the release's own: `PACKAGE_SIGNING_KEY`, the Ed25519 key of the
Package Signer every release signs the Client's archives with. Its certificate,
which the Package Root compiled into the Client and the Server issued, is
`packaging/package-signer.der`, and every `.sig` carries it. Replacing the key
is a new key, a new certificate from the same Root, a new secret and a reviewed
change to that file; no installation changes. It is a secret of the GitHub
environment `Package Signing`, not of the repository. Only the `sign` job names
that environment, and it receives the key only on the push of a `v<version>` tag
and after a second person with write access approves the run. The job checks out
no code and builds nothing, and it removes the key from the runner whatever the
outcome. What this does not close: a repository admin can change the environment
or replace the secret, a changed workflow on a tagged commit runs with the key
once someone approves it, and a key that leaks signs Packages that every
installation accepts until its Package Signer's certificate expires; there is no
revocation.

The fleet's own credentials
are kept differently, and each is a secret in the sense of the rule above:

- **A Space's enrolment key is stored recoverably on the Server's disk.** It is
  kept whole, not as a hash, so the Server can show the same key again after a
  restart; only an explicit rotation replaces it. Whoever reads the Server's
  data directory, or a backup of it, can enrol hosts into that Space until the
  key is rotated, and rotation does not invalidate the hosts already enrolled.
  The files are owner-only, like everything under `data_dir`.
- **Client secrets and access tokens are stored only as a SHA-256 hash.** The
  Server keeps no value that could be presented. Both are 256 random bits, which
  is why a fast hash serves where a password would need a slow one.
- **`state.json` on a host holds the client secret and the access token** in
  clear, in a file only its owner can read. A token never expires unless the
  Server sets `token_lifetime_secs`, so whoever copies the file can act as that
  host until a new token is issued.

The Server's log never carries a key, a client secret or a token, and the
Client's debug form of its credentials prints neither secret.

## Actions in the workflows

Every action the workflows run, GitHub's own `actions/*` included, is pinned to
a full commit SHA, with the ref it was taken from in a comment on the same line:
the release tag as `# vX.Y.Z`, or, for a reusable workflow of the organisation's
own `neteye-platform` repositories, which publish no tags, the branch (`#
main`). CI resolves each ref and checks that it still leads to the pinned
commit: a tag must point to it, a branch must contain it. The organisation
enforces the same pinning as a GitHub setting, which refuses a run that
references an action by a tag. This is held by
[`scripts/check-action-refs.sh`](../scripts/check-action-refs.sh). Renovate, on
the organisation preset, raises every update; a branch comment says only that
the commit was on the branch, not which state of it was reviewed.

## Fleet trust model

**Admission is a fleet-wide trust boundary; within it the host is the only bound
between Agents**.
A peer reaches the OpAMP endpoint and the package download by presenting the
bearer access token of a host that enrolled with a Space's key, the one proof
the Agent plane admits by.
The Server derives the **host** from the token, never from what a request says,
and an `instance_uid` first reported by one host is not spoken for by another:
such a report is refused, and one host owns at most 256 `instance_uid`s. A token
is not bound to one `instance_uid`, which is self-asserted and which the Server
may re-key. A Space groups hosts; it is not a boundary between them.

The consequence, which is a design property rather than a defect: **anyone who
holds a Space's enrolment key can enrol a host**, with no operator approval, and
a host so enrolled is inside the fleet's trust boundary until its token is
replaced. This is _not_ an unauthenticated exposure: it is bounded by admission,
and the key is a secret (see [Secrets](#secrets)).

**A host receives from the Server only what is released to an Agent it speaks
for**.
A composed configuration travels only to the Agent it was released to, and the
package download serves an uploaded artifact only to a host one of whose Agents
is offered it; every other request is answered `404`, as for an artifact the
store does not hold, so a host can neither fetch another partition's builds nor
list the store. The bound is no stronger than the partition: a host that reports
another partition's attributes under a fresh `instance_uid` is assigned by that
partition's next rollout, and the fleet view shows such an Agent waiting before
the press.

**Installing the Client is a pre-enrolment surface, bounded by what the build
fixes.** A host that holds no credential fetches the two install scripts and
a Client archive on the Agent plane; what they serve is bounded by the Server's
own build — two compiled-in scripts, and the signed `supervisor` package of
its own release or of a release from `0.5.0` up to it, which the caller may
name — so the routes leak nothing of the fleet beyond which of those releases
the store holds, and every refusal is one identical `404`. An older release is
no wider a surface: it is as signed as the current one, and the same archive
is public on the project's releases. On first install the trust is
the transport: the host fetched the script over TLS, verifying the Server
against the trust it already holds (a preprovisioned CA or the system roots),
at TLS 1.3 or, on Windows Server 2019, which offers none, at TLS 1.2, and
the script runs the
Client's own install without re-checking the archive's signature — the Server
serves that archive only after verifying its signature up to the compiled-in
Package Roots. A Client's later self-updates are checked client-side against
those same Package Roots, as always.

The script does not check the archive against a digest either, and that is
deliberate. A digest would come from the same Server that serves the archive, so
a host that trusts the Server's certificate to authenticate the archive gains
nothing by also trusting it to name the archive's hash; and an operator who does
not trust that certificate cannot be helped by a digest the Server supplies.
The certificate chain to a CA the host already trusts is the whole of what
authenticates the Server on a first install.

**What this means for operators:** treat one fleet (one Server, one shared
set of Spaces) as a single trust domain, and do not place mutually distrusting
hosts in one fleet; isolate them by separate Server instance or network
segment. A new token cuts the old one off, but the client secret in the same
`state.json` can obtain another. Resetting the host and enrolling it again makes
a new client and leaves the old one valid until an operator revokes it:
`classis-server-cli agent revoke <agent-id>` deletes the host's client, so
neither its client credentials nor its token admit it, ends its WebSocket
sessions, and forgets its Agents. Finding out what a leaked `state.json` was
used for, and cleaning the machine, remain manual incident response, outside
what the product supports ([Non-Goals](SPECIFICATION.md#non-goals)). A leaked
Space enrolment key is replaced with
`classis-server-cli space rotate-key <name>` on the Server's operator socket.
That socket serves the Server's account and root alone — the peer's account is
read from the connection before a byte of its request — so either can create
Spaces and obtain or rotate their keys. The
Server does not check who can write the socket's directory, which is safe in a
pod of its own and not on a host with other accounts, as described in
[The operator's socket](manual/server.md#the-operators-socket).

## Supported versions

Security fixes land on `main` and ship in the next release. Only the latest
release is supported: before 1.0 no fix is backported to an earlier one, so the
remedy for a vulnerable version is an upgrade — through the fleet's own
self-update where the Client is concerned. Each fix is listed in the release
notes of the release that carries it.

| Version                         | Supported |
| ------------------------------- | --------- |
| the latest `v<version>` release | ✅        |
| any earlier release             | ❌        |
