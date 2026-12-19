# Clavesight

**Find the systems that will not be ready for post-quantum cryptography.**

Quantum computers will one day break the cryptography that protects today's
connections, and data recorded now could be decrypted then. Moving to
post-quantum algorithms such as ML-KEM takes years. The first step is knowing
which of your servers, clients and machines can make the move.

Clavesight is a single program that tells you:

| It scans | With | You see |
| --- | --- | --- |
| **Servers** | `clavesight example.com 443` | the protocols, key exchanges, ciphers, certificates and host keys they accept |
| **Clients** | `clavesight -listen :8443` | what they offer when they connect |
| **Machines** | `clavesight host` | their libraries, settings, certificates, services, containers and disk encryption |

Each finding is **recommended**, **acceptable** or **non-compliant** against a
[security policy](docs/POLICIES.md) you can change. The built-in one is
post-quantum: RSA and elliptic curves are non-compliant, and hybrids with ML-KEM
are not.

## What a report looks like

```text
Harvest now, decrypt later:  partly protected (X25519MLKEM768; classical key exchange still accepted)
Post-quantum status:         not yet (certificate is classical)

NON-COMPLIANT FINDINGS
----------------------
  * Protocol version: TLS 1.2 (no post-quantum key exchange)
  * 7 TLS 1.3 key exchange groups: x25519, x448, secp256r1 (P-256), secp384r1 (P-384), secp521r1 (P-521), ffdhe2048, ffdhe3072 (quantum-vulnerable)
  * Certificate key: RSA 2048 bits in certificate CN=localhost (RSA: quantum-vulnerable)
```

This is part of a real report. See a [full one](docs/examples/server-report.md),
or the [web page version](docs/examples/server-report.html) (download it and
open it in a browser).

Scan many servers and machines, and Clavesight turns the results into one
readiness report for your whole environment:

```text
          NOT READY  PARTLY  UNKNOWN  READY  TOTAL
Servers   0          0       0        1      1
Machines  0          0       0        0      0
Clients   0          0       0        0      0
```

## Features

- **Many protocols:** TLS, SSH, QUIC, DTLS, IPsec, OpenVPN, RDP, VNC,
  databases, mail and more, [usually detected automatically](docs/PROTOCOLS.md).
- **Reports to suit:** text, Markdown, a web page, JSON, or a
  [CycloneDX](https://cyclonedx.org/) **CBOM** (Cryptography Bill of
  Materials), a standard list of your cryptography.
- **Whole environments:** scan lists of targets or an `nmap` result, keep the
  history in one file, and label your networks.
- **Nothing to install:** one program, no database. It runs from a USB stick or
  a file share on Linux, Windows, macOS and FreeBSD. Machine scans do not yet
  read macOS libraries and packages.

## Quick start

Download one file for your system from the
[latest release](https://github.com/clavesight/clavesight/releases/latest).
[Getting the program](docs/README.md#getting-the-program) says how to check it,
what to do if Windows or macOS warns you, and how to build it yourself with Go.

On Linux, macOS and FreeBSD, give the file a short name and make it runnable,
in the folder you downloaded it to:

```sh
mv clavesight-linux-amd64 clavesight        # use the name of your file
chmod +x clavesight
```

On Windows, type `.\clavesight-windows-amd64.exe` in place of `./clavesight`.
Then:

```sh
./clavesight example.com 443                # scan a server
./clavesight host                           # scan this machine
./clavesight -from clavesight.jsonl         # the readiness report
```

## Documentation

- [Getting started](docs/GETTING-STARTED.md): your first scans.
- [User guide](docs/README.md): every guide and option.
- [Supported protocols](docs/PROTOCOLS.md) and
  [what has been tested](docs/TESTED.md).
- [Security](SECURITY.md): how to report a security problem.

## Please scan responsibly

A scan makes many connections to each server, some deliberately incomplete.
They show in logs and may set off an intrusion detection system. **Scan only
servers you are allowed to scan.**

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
