# Draft: specification change for the first install on Windows Server 2019

Status: DRAFT. Only a human lands a change to docs/SPECIFICATION.md
(AGENTS.md section 3, rule 5).

Reason: Windows Server 2019 is a supported platform, and its Schannel offers no
TLS 1.3 (Microsoft, "Protocols in TLS/SSL (Schannel SSP)": TLS 1.3 is supported
starting in Windows 11 and Windows Server 2022). A PowerShell script on that
host cannot make a TLS 1.3 connection, so its first install cannot be TLS 1.3.
The Client itself uses rustls and is not affected.

How the install chooses: the host's TLS stack decides what can be offered, so
the command names the versions itself and does not ask the operating system for
its defaults. `SecurityProtocol = SystemDefault` was tried and rejected: on the
test VM, Windows Server 2019, the host then offered TLS 1.0 alone and the proxy
refused it. Naming `Tls12` works there. Where the host offers TLS 1.3 (Windows
11, Windows Server 2022 and 2025) the command names `Tls12, Tls13` and the
handshake settles on TLS 1.3, which needs a check that the host offers it: the
`Tls13` name exists from .NET Framework 4.8, and a Windows Server 2019 with
.NET 4.8 has the name but no TLS 1.3 in its Schannel.

## 1. Security principle (SPECIFICATION.md, "Security before convenience")

Old:

> Every connection that leaves the host is TLS 1.3; plaintext is accepted on the
> loopback alone, and the Client verifies the certificate of the reverse proxy
> in front of the Server.

New:

> Every connection that leaves the host is TLS 1.3, with one exception: the
> first installation of the Client on Windows Server 2019, whose operating
> system offers no TLS 1.3, downloads the install script and the Client's
> archive over TLS 1.2. Where the operating system offers TLS 1.3, the
> installation uses it. The Server is verified against the trust the host
> already holds in either case, and once installed the Client speaks TLS 1.3
> alone. Plaintext is accepted on the loopback alone, and the Client verifies
> the certificate of the reverse proxy in front of the Server.

## 2. Q-1 (Secure by default)

Old:

> The Server speaks plain HTTP and is reached only through a reverse proxy that
> terminates TLS 1.3;

New:

> The Server speaks plain HTTP and is reached only through a reverse proxy that
> terminates TLS 1.3, and TLS 1.2 as well for the first installation of the
> Client on Windows Server 2019;

## Consequences outside the specification (not part of the draft)

- The proxy accepts TLS 1.2 on the Server's hostname, the same one the install
  routes are served from: TLS versions are negotiated per hostname, before any
  HTTP path is known. TLS 1.2 is therefore open to any client of that hostname,
  and the proxy is not a boundary for it. The Client's own requirement of TLS 1.3
  on its connections is the Client's, and it is what keeps an installed host from
  downgrading.
- The install script and the one-line command no longer assert TLS 1.3. They
  name TLS 1.2 as the floor and add TLS 1.3 only where the host's Windows build
  offers it.
- Docs naming "TLS 1.3 only" (README, setup, server manual, ARCHITECTURE) get an
  exception sentence naming Windows Server 2019 alone, in the same change.

## Verified on Windows Server 2019

Run by hand on Windows Server 2019 Datacenter (build 17763), Windows PowerShell
5.1.17763.9488, .NET Framework 4.7.2 (Release 461814), against a Server behind a
reverse proxy with a throwaway CA. Nothing was installed and the host was not
enrolled: every run was non-elevated, and the script's own first check stops it
there.

- The session's default protocols were `Tls, Tls11, Tls12`, and the
  `SecurityProtocolType` enum has no `Tls13`.
- `[Net.ServicePointManager]::SecurityProtocol = 12288` fails with "Cannot
  convert value ... to type System.Net.SecurityProtocolType". The command
  `enrol-command` prints today therefore cannot run on this host.
- A handshake with TLS 1.2 to the proxy succeeds (`SslStream` reports `Tls12`);
  the same handshake to a TLS 1.3-only listener fails with "A call to SSPI
  failed".
- With `SecurityProtocol = Tls12` the proposed one-liner fetched `install.ps1`
  over TLS 1.2, built the scriptblock, bound `-Url` and `-Key`, and stopped at
  `classis install: run this from an elevated PowerShell`. Pointed at the TLS
  1.3-only listener it failed with "The underlying connection was closed: An
  unexpected error occurred on a send".
- An `HttpWebRequest` with redirects off, as `Get-Archive` makes it, reached the
  archive route over TLS 1.2 and read the Server's `404` (that Server held no
  Client package).

Not tested: the full install and enrolment, a certificate chain from a CA the
host already trusts (the test accepted the proxy's certificate for the session),
and Windows 10 and Windows Server 2022 or 2025.

## Open

- How the command knows the host offers TLS 1.3. Proposed: the Windows build
  number, 20348 (Windows Server 2022) or higher, together with the `Tls13` name
  in the enum. The alternative, `Tls12` on every Windows version, makes the
  exception cover the install on all of them, not Windows Server 2019 alone.

## Still to verify

- The build-number check on Windows Server 2019: it must choose `Tls12`.
- That the same command negotiates TLS 1.3 on Windows Server 2022 or 2025 and
  Windows 11.
