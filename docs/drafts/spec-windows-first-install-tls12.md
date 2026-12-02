# Draft: specification change for the first-install download on Windows

Status: DRAFT. Only a human lands a change to docs/SPECIFICATION.md
(AGENTS.md section 3, rule 5).

Reason: Windows Server 2019 is a supported platform, and its Schannel offers no
TLS 1.3 (Microsoft, "Protocols in TLS/SSL (Schannel SSP)": TLS 1.3 is supported
starting in Windows 11 and Windows Server 2022). A PowerShell script on that
host cannot make a TLS 1.3 connection, so the first install cannot be TLS 1.3.
The Client itself uses rustls and is not affected.

## 1. Security principle (SPECIFICATION.md, "Security before convenience")

Old:

> Every connection that leaves the host is TLS 1.3; plaintext is accepted on the
> loopback alone, and the Client verifies the certificate of the reverse proxy
> in front of the Server.

New:

> Every connection that leaves the host is TLS 1.3, with one exception: the
> first installation of the Client on Windows downloads the install script and
> the Client's archive over TLS 1.2, because the script runs on the operating
> system's own TLS stack and Windows Server 2019 offers no TLS 1.3 there. The
> Server is verified against the trust the host already holds in either case,
> and once installed the Client speaks TLS 1.3 alone. Plaintext is accepted on
> the loopback alone, and the Client verifies the certificate of the reverse
> proxy in front of the Server.

## 2. Q-1 (Secure by default)

Old:

> The Server speaks plain HTTP and is reached only through a reverse proxy that
> terminates TLS 1.3;

New:

> The Server speaks plain HTTP and is reached only through a reverse proxy that
> terminates TLS 1.3, and TLS 1.2 as well for the first installation of the
> Client on Windows;

## Consequences outside the specification (not part of the draft)

- The proxy must accept TLS 1.2 on the hostname hosts install from. TLS
  versions are negotiated per hostname, before any HTTP path is known, so the
  proxy cannot allow TLS 1.2 for the install routes alone.
- The Client keeps requiring TLS 1.3 on its own connections, so it never
  downgrades to what the proxy additionally accepts.
- Docs naming "TLS 1.3 only" (README, setup, server manual, ARCHITECTURE) get an
  exception sentence in the same change.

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

## Open for the specification owner

- Whether the proxy accepts TLS 1.2 on the Server's main hostname, or the
  install routes get a hostname of their own that does.
- Whether the exception covers every Windows version or only those without TLS
  1.3, and whether it ends on a date (for example, when Windows Server 2019
  leaves support).
- Whether `install.ps1` restores the session's previous `SecurityProtocol` when
  it finishes. The one-liner changes it before the script exists.

