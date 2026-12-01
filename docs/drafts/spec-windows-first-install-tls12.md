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
