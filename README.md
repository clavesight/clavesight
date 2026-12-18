# clavesight

**Find the systems that will not be ready for post-quantum cryptography.**

Quantum computers will one day break the public-key cryptography (RSA,
elliptic curves, Diffie-Hellman) that protects today's connections, and data
recorded now can be decrypted later. Moving to post-quantum algorithms such as
ML-KEM takes years, and the first step is knowing which of your servers,
clients and machines can and cannot make the move.

clavesight is a single program that reports the asymmetric cryptography of:

- **Servers** (`clavesight example.com 443`): connects, and lists every
  protocol version, key exchange group (including post-quantum ones),
  signature scheme, cipher suite, certificate and host key the server accepts.
- **Clients** (`clavesight -listen :8443`): waits for clients to connect and
  reports what they offer.
- **Machines** (`clavesight host`): reports on the machine it runs on, with no
  network traffic: cryptographic libraries, packages, system crypto policy
  (Red Hat's crypto policy, Windows' SChannel), Java, certificates and the
  services that use them, containers and disk encryption.

Every finding is classified as **recommended**, **acceptable** or
**non-compliant** against a security policy that you can change without
rebuilding the program. The built-in policy is a post-quantum one: RSA, ECDSA
and elliptic-curve or finite-field Diffie-Hellman are non-compliant, because a
quantum computer breaks them, and hybrids with ML-KEM are not.

## What a report looks like

```
CLAVESIGHT REPORT
=================
Target:     127.0.0.1 port 14443 (IP address 127.0.0.1)
Service:    TLS
Policy:     clavesight built-in policy, version 2026-12-10 (built-in)

NON-COMPLIANT FINDINGS
----------------------
  * Protocol version: TLS 1.2 (no post-quantum key exchange)
  * TLS 1.3 key exchange group (2): x25519, secp256r1 (P-256) (quantum-vulnerable)
  * TLS 1.2 cipher suite: TLS_RSA_WITH_AES_128_CBC_SHA (RSA-key-transport: no forward secrecy; RSA: quantum-vulnerable; HMAC-SHA-1: SHA-1 is deprecated)
  * Certificate key: RSA 2048 bits in certificate CN=localhost (RSA, RSA-2048: quantum-vulnerable)

PROTOCOL VERSIONS
-----------------
  TLS 1.0  no
  TLS 1.1  no
  TLS 1.2  yes  non-compliant (no post-quantum key exchange)
  TLS 1.3  yes  recommended

KEY EXCHANGE
------------
  TLS 1.3 groups
    X25519MLKEM768     hybrid post-quantum (ML-KEM + elliptic curve)  0x11EC  recommended
    x25519             elliptic curve                                 0x001D  non-compliant (X25519: quantum-vulnerable)
    secp256r1 (P-256)  elliptic curve                                 0x0017  non-compliant (P-256: quantum-vulnerable)
```

(Shortened; a full report also lists signature schemes, cipher suites and
certificates.)

Scan many servers and machines into one history file, and clavesight turns it
into a post-quantum readiness report for the whole environment:

```
          not ready  partly  unknown  ready  total
Servers   0          0       0        1      1
Machines  0          0       0        0      0
Clients   0          0       0        0      0

READY       127.0.0.1:14443 at demo on dev  [TLS]
            accepts X25519MLKEM768
```

## Features

- **Many protocols:** TLS (including 1.3 and ML-KEM), SSH, QUIC, DTLS, IKE
  (IPsec), OpenVPN, RDP, VNC, PPTP, Oracle Net, PostgreSQL, MySQL/MariaDB, SQL
  Server, and STARTTLS on SMTP, IMAP, POP3, FTP, LDAP, XMPP, NNTP,
  ManageSieve, IRC and LMTP. The protocol is detected automatically in most
  cases. See [docs/PROTOCOLS.md](docs/PROTOCOLS.md) for what has been tested
  and the known limits.
- **Five kinds of output:** readable text, Markdown, a web page (HTML), JSON, or a
  [CycloneDX](https://cyclonedx.org/) 1.7 **CBOM** (Cryptography Bill of
  Materials), for one scan or for a whole environment.
- **Scale:** scan a list of targets, or turn the output of `nmap` into one (ports that
  can misbehave when probed, such as printers, are left out for you to review). Keep the
  results in one history file, label networks with `-site NAME`, and produce the
  readiness report as text, Markdown, HTML or CSV.
- **Your own policy:** the built-in policy fails classical public-key
  cryptography (RSA, ECDSA, elliptic curves) and passes hybrids with ML-KEM.
  Print it with `-write-policy`, edit it, and classify with `-policy FILE`.
- **One file, nothing to install:** a single program of about 19 MB with no
  database and no runtime files. It runs from a USB stick or a file share, on
  Linux, Windows and FreeBSD.

## Quick start

**Download a ready-built program** from the
[latest release](https://github.com/clavesight/clavesight/releases/latest):
one file for Linux (amd64, arm64), Windows, macOS (Intel and Apple silicon)
or FreeBSD, with nothing to install. Check it against `SHA256SUMS` on the
same page.

Or build it yourself. You need [Go](https://go.dev/dl/):

```sh
CGO_ENABLED=0 go build -o clavesight ./cmd/clavesight

./clavesight example.com 443                   # scan a server: summary, saved to clavesight.jsonl
./clavesight -report text example.com 443      # the same, with the full report
./clavesight -report json example.com 443      # the full report as JSON (or html, markdown, cbom)
./clavesight host                              # scan this machine
./clavesight -listen :8443                     # report what clients offer

# a list of servers, then the readiness report
./clavesight -targets servers.txt
./clavesight -from clavesight.jsonl
```

`CGO_ENABLED=0` makes a fully self-contained program that runs on any Linux
distribution.

## Documentation

- [docs/GETTING-STARTED.md](docs/GETTING-STARTED.md): your first scans, and how
  to read them.
- [docs/README.md](docs/README.md): the user guide, with every option.
- [An example report](docs/examples/server-report.md) of a server (also as a
  [web page](docs/examples/server-report.html): download it and open it in a
  browser).
- [SECURITY.md](SECURITY.md): how to report a security problem.
- [docs/PROTOCOLS.md](docs/PROTOCOLS.md): protocols and products tested, and
  known limits.

## Please scan responsibly

A scan makes 50 to 80 connections to each server, many of them deliberately
incomplete. That shows up in the server's logs and may trigger an intrusion
detection system. **Scan only servers you are allowed to scan.**

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
