# Clavesight

**Clavesight inventories the cryptography used across your IT infrastructure,
giving you visibility of which systems are ready for post-quantum cryptography
and which are not.**

A large enough quantum computer would break RSA and elliptic-curve
cryptography. Today these secure most network connections, sign certificates
and software, and protect the keys to some stored data. Traffic recorded or
files copied now could be decrypted once such a computer exists. Post-quantum
algorithms, such as ML-KEM, are designed to resist it. Moving to them takes
time, and begins with knowing what you have. Clavesight helps you with that
first step.

## What it examines

| Subject | Command | What Clavesight reports |
| --- | --- | --- |
| A server | `clavesight example.com 443` | the protocol versions, key exchanges, ciphers, certificates and host keys it accepts |
| A client | `clavesight listen :8443` | what the client offers when it connects |
| The machine it runs on | `clavesight host` | its cryptographic libraries, settings, certificates, keys, services, containers, VPNs and disk encryption |

Servers may use TLS, SSH, QUIC, IPsec, OpenVPN, RDP, VNC and
[other protocols](docs/PROTOCOLS.md), including those of common databases and
mail systems.

## Example

This excerpt is from the report on a web server that offers a post-quantum key
exchange (PQ) and still accepts classical ones, for clients that have nothing
else:

```text
Key exchange:  PQ with fallback (X25519MLKEM768; also accepts classical key exchange)
Certificate:   Classical
PQ readiness:  Ready
...
COMPLIANT FINDINGS
------------------
  ...
  * TLS 1.3 key exchange group: X25519MLKEM768 (compliant)
  ...
  * Protocol version: TLS 1.2 (compliant; fallback for clients without post-quantum)
  * 7 TLS 1.3 key exchange groups: x25519, x448, secp256r1 (P-256), secp384r1 (P-384), secp521r1 (P-521),
    ffdhe2048, ffdhe3072 (compliant; fallback for clients without post-quantum)
  ...
NON-COMPLIANT FINDINGS
----------------------
  ...
  * 4 TLS 1.2 cipher suites: TLS_RSA_WITH_AES_256_GCM_SHA384, TLS_RSA_WITH_AES_128_GCM_SHA256,
    TLS_RSA_WITH_AES_256_CBC_SHA256, TLS_RSA_WITH_AES_128_CBC_SHA256 (RSA-key-transport: no forward
    secrecy; quantum-vulnerable)
```

"Key exchange" says whether a client that prefers post-quantum cryptography
gets it. If not, traffic recorded today can be decrypted by a future quantum
computer. "Certificate" is what proves who the server is, and "PQ readiness" takes
both into account.

Each finding is **compliant** or **non-compliant** with a
[security policy](docs/POLICIES.md). Clavesight has two, and you can write your
own:

| Policy | The question it answers |
| --- | --- |
| **standard** (the default) | Is this as good as a well-run public system can be today? |
| **strict** | Is this ready for the next step, which not everyone can take yet? |

Today they differ in one thing. Post-quantum certificates are not yet widely
available, so the standard policy allows classical ones, and the strict policy
does not.

You can also read a complete [example report](docs/examples/server-report.md),
or download the [web page version](docs/examples/server-report.html) and open
it in a browser.

## The readiness report

Each scan adds its results to a file. From that file, Clavesight produces a
single report showing whether the key exchange of each system is ready for
quantum computers, and why. It also shows the certificate or host key, and
whether the system is ready for post-quantum cryptography as a whole.

To scan many servers at once, give Clavesight a list of them. It can prepare
the list from `nmap` results.

Reports are available as text, Markdown, web pages, JSON, CSV (readiness only)
and [CycloneDX](https://cyclonedx.org/) CBOM (Cryptography Bill of Materials),
a standard inventory format.

## Installing

Clavesight is a single program file, with no database and nothing to install.
Download the file for your system from the
[latest release](https://github.com/clavesight/clavesight/releases/latest).

| System | Notes |
| --- | --- |
| Linux, Windows, FreeBSD | tested |
| macOS | tested on one Intel Mac with macOS 26. On Apple silicon the automated tests pass, but no real scan has been tried. Machine scans do not read libraries or packages |

[Getting the program](docs/README.md#getting-the-program) explains how to check
a download, how to respond to warnings from Windows or macOS, and how to build
Clavesight yourself.

## Quick start

On Linux, macOS or FreeBSD, rename the downloaded file and make it executable:

```sh
mv clavesight-linux-amd64 clavesight        # use the name of your file
chmod +x clavesight
```

Then:

```sh
./clavesight example.com 443   # scan a server
sudo ./clavesight host         # scan this machine
./clavesight report            # report on readiness
```

On Windows, type `.\clavesight-windows-amd64.exe` in place of `./clavesight`,
and run the machine scan from an administrator's terminal, without `sudo`.

A machine scan also works without these rights, and states that some things
could not be seen.

## Before you scan

- **Obtain permission.** A server scan makes many connections, some of them
  deliberately incomplete. They appear in logs and may trigger an intrusion
  detection system. Scan only servers that you are allowed to scan.
- **Protect the reports.** They list the weaknesses of your systems.
- **Treat an absence with care.** Some servers do not answer plainly, and
  [a missing result is not a "no"](docs/README.md#a-missing-result-is-not-a-no).

On the network, the three kinds of scan behave differently:

| Scan | Connections Clavesight makes |
| --- | --- |
| A server | to the server you name |
| A client (`clavesight listen`) | none: it waits for the client to connect |
| The machine it runs on (`clavesight host`) | none, unless you add `--probe-services`, which connects to that machine's own services |

A scan of the machine changes nothing on it apart from writing report files.

## Documentation

| Guide | Contents |
| --- | --- |
| [Getting started](docs/GETTING-STARTED.md) | your first scans |
| [User guide](docs/README.md) | every guide and option |
| [Supported protocols](docs/PROTOCOLS.md) | what can be scanned |
| [What has been tested](docs/TESTED.md) | the products Clavesight has been tried against |
| [Security](SECURITY.md) | how to report a security problem |

## Licence

Clavesight is available under the Apache License 2.0. See [LICENSE](LICENSE).

The program also contains libraries from other projects. `clavesight licences`
prints their licences.
