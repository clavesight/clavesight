# clavesight

clavesight connects to a server and reports every asymmetric (public-key)
cryptographic algorithm it supports: protocol versions, key exchange
groups (including post-quantum ML-KEM), signature schemes, cipher suites,
certificates and host keys. Each finding is classified as **recommended**,
**acceptable** or **non-compliant** against a security policy, which you
can change without rebuilding the program.

It can also work the other way round (**listening mode**). In this mode
it waits for clients to connect and reports what they offer.

A second kind of scan, `clavesight host`, reports on the machine
clavesight runs on: its cryptographic libraries, system settings (Red
Hat's crypto policy, Windows' SChannel), Java and the
cryptography software brings with it. See
[Scanning this machine](#scanning-this-machine-clavesight-host).

Reports come as readable text, Markdown, a web page (HTML), JSON, or a
CycloneDX 1.7 **CBOM** (Cryptography Bill of Materials). Results from many servers, many runs
and many machines can be kept in one history file and turned into a
single CBOM for the whole environment.

clavesight is a single program file with no database and nothing to
install, so it can be carried on a USB stick or run from a file share.

[PROTOCOLS.md](PROTOCOLS.md) lists which protocols and products have been
tested, and known limits. [INTERNALS.md](INTERNALS.md) explains what
is scanned, how and why.

---

## Contents

1. [Getting the program](#getting-the-program)
2. [Scanning one server](#scanning-one-server)
3. [Choosing the output: text, Markdown, HTML, JSON or CBOM](#choosing-the-output-text-markdown-html-json-or-cbom)
4. [Protocols](#protocols)
5. [Security policies](#security-policies)
6. [HTTPS redirects](#https-redirects)
7. [HTTP/3](#http3)
8. [Scanning many servers](#scanning-many-servers)
9. [The results file and the environment CBOM](#the-results-file-and-the-environment-cbom)
10. [Post-quantum readiness report](#post-quantum-readiness-report)
11. [Listening mode: reporting on clients](#listening-mode-reporting-on-clients)
12. [Scanning this machine (`clavesight host`)](#scanning-this-machine-clavesight-host)
13. [All options](#all-options)
14. [Things to know before scanning](#things-to-know-before-scanning)

---

## Getting the program

**Download.** The [latest release](https://github.com/clavesight/clavesight/releases/latest)
has a ready-built program for each system, with nothing to install:

| File | System |
|---|---|
| `clavesight-linux-amd64`, `clavesight-linux-arm64` | Linux |
| `clavesight-windows-amd64.exe` | Windows |
| `clavesight-darwin-arm64`, `clavesight-darwin-amd64` | macOS (Apple silicon, Intel) |
| `clavesight-freebsd-amd64` | FreeBSD |

`SHA256SUMS` on the same page lists the checksum of each file. On Linux,
check a download with `sha256sum -c --ignore-missing SHA256SUMS`. On a Mac,
compare the output of `shasum -a 256 clavesight-darwin-arm64` with its line in
that file. On Linux, Mac and FreeBSD, make the file runnable with `chmod +x`.

**Build it yourself.** clavesight is written in Go. To build it you need Go
installed. Then, in the project folder:

```sh
CGO_ENABLED=0 go build -o clavesight ./cmd/clavesight
```

`CGO_ENABLED=0` makes the program entirely self-contained. Without it, a
Linux build made on a machine with a C compiler depends on that system's
C library (glibc). It may then refuse to start on an older distribution,
or on one using a different C library, such as Alpine. The only
difference in use is that host names are looked up with ordinary DNS
and the hosts file. Names known only through LDAP/SSSD or mDNS (`.local`)
are not found; scan those by IP address, with `-sni` for the name.

On Windows, in PowerShell, set it first: `$env:CGO_ENABLED=0`, then
`go build -o clavesight.exe ./cmd/clavesight`.

To build for another system, for example to put Windows, Mac and Linux
copies on one USB stick:

```sh
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o clavesight.exe ./cmd/clavesight
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -o clavesight-mac ./cmd/clavesight
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -o clavesight-linux ./cmd/clavesight
```

Each build is one file of about 19 MB that runs on its own.

`clavesight -version` says which release you have, for example
`clavesight v0.1.0 (go1.27.4 linux/amd64)`. A copy you built yourself says
`dev`, with the git commit if there is one. A CBOM records the version in its
tool entry.

On Windows, type `clavesight.exe` where the examples below say
`clavesight`. On Linux and Mac, use `./clavesight` when running it from
the current folder.

**Saving output on Windows.** In Windows PowerShell 5.1 (the one built
into Windows), `clavesight … > file.json` saves the file as UTF-16, not
the UTF-8 clavesight writes, and some tools that read CBOMs and JSON
refuse UTF-16. Use `cmd.exe`, PowerShell 7, or
`clavesight … | Out-File -Encoding utf8 file.json` instead. The results
file (`-save`) is written by clavesight itself and is always UTF-8.

---

## Scanning one server

clavesight has two kinds of scan, chosen by the first word:

- `clavesight net …` scans over the network: servers, lists of servers
  and clients. It is the default, so the word `net` can be left out, as
  in all the examples below.
- `clavesight host` scans the machine it runs on (see
  [Scanning this machine](#scanning-this-machine-clavesight-host)).

To scan a server whose name is literally `host` or `net`, write the
word: `clavesight net host 443`.

Give a host name (or IP address) and a port:

```sh
clavesight example.com 443
clavesight example.com:443          # the same
clavesight [2001:db8::1]:22         # IPv6 addresses go in square brackets
```

clavesight works out the protocol by itself (TLS, SSH, a mail server
using STARTTLS, and so on; see [Protocols](#protocols)). A scan usually
takes a few seconds and makes 50 to 80 connections to the server.

Part of a text report:

```text
CLAVESIGHT REPORT
=================
Target:     example.com port 443 (IP address 192.0.2.10)
Service:    HTTPS (TLS)
Scanned:    2026-12-06 16:24:19 UTC, took 2.2 seconds
Policy:     clavesight built-in policy, version 2026-12-16 (built-in)

COMPLIANT FINDINGS
------------------
  * Protocol version: TLS 1.3 (recommended)
  * TLS 1.3 key exchange group: X25519MLKEM768 (recommended)
  * 2 TLS 1.3 cipher suites: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256 (recommended)
  * TLS 1.3 cipher suite: TLS_AES_128_GCM_SHA256 (acceptable; AES-128: Grover's algorithm halves its strength, so AES-256 is preferred)

NON-COMPLIANT FINDINGS
----------------------
  * Protocol version: TLS 1.2 (no post-quantum key exchange)
  * 2 TLS 1.3 key exchange groups: x25519, secp256r1 (P-256) (quantum-vulnerable)
  * TLS 1.2 cipher suite: TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA (ECDHE, ECDSA: quantum-vulnerable; HMAC-SHA-1: deprecated)
  * Certificate key: ECDSA P-256 in certificate CN=example.com (ECDSA, P-256: quantum-vulnerable)

PROTOCOL VERSIONS
-----------------
  VERSION  OFFERED  COMPLIANCE
  TLS 1.3  yes      recommended
  TLS 1.2  yes      non-compliant (no post-quantum key exchange)
  TLS 1.1  no
  TLS 1.0  no

KEY EXCHANGE
------------
  TLS 1.3 groups
    NAME               TYPE                                           ID      COMPLIANCE
    X25519MLKEM768     hybrid post-quantum (ML-KEM + elliptic curve)  0x11EC  recommended
    x25519             elliptic curve                                 0x001D  non-compliant (X25519: quantum-vulnerable)
    secp256r1 (P-256)  elliptic curve                                 0x0017  non-compliant (P-256: quantum-vulnerable)
    ...
```

Two lines at the top of every report (a server, a client or a machine) give
the answer at a glance:

- **Harvest now, decrypt later** is about key exchange only. An attacker can
  record traffic today and decrypt it once a quantum computer exists, unless
  the key exchange is post-quantum. The answer is *protected* (only
  post-quantum key exchange is accepted), *partly protected* (post-quantum
  is accepted, but so are classical groups or TLS 1.2, so a client that
  cannot do ML-KEM is not protected) or *exposed* (no post-quantum key
  exchange).
- **Post-quantum status** also looks at the certificate. It is *PQC safe*
  (protected, a post-quantum certificate, nothing classical accepted),
  *PQC capable* (post-quantum key exchange and certificate are offered,
  classical still accepted) or *not yet*, with the reason in brackets.
  A classical certificate does not affect harvest now, decrypt later, so it
  only holds this line back. Until post-quantum (ML-DSA) certificates are
  common, most servers will show *not yet*. For SSH the host key takes the
  place of the certificate, and no SSH server has a post-quantum host key yet.

For an IKE (IPsec VPN) server, IKEv2 adds the post-quantum exchange to a
classical one, or uses ML-KEM on its own. If the server accepts ML-KEM, clavesight also offers no
ML-KEM at all, and the report says whether ML-KEM is **required**. Only a
server that requires it, and does not allow IKEv1, is *protected*; its
classical groups are then judged as half of a hybrid. Where ML-KEM is
optional, or the answer could not be determined, the server is *partly
protected* and its classical groups are judged on their own, as a client
can use one alone. The same applies to the groups in a VPN client's
proposal. Results saved by v0.4.0 and earlier did not check this, so
`-from` treats their ML-KEM as not known to be required. The status line
says *not assessed*, as the scan does not look at the key the server
authenticates with. ML-KEM counts
whether it is the first key exchange or one added to a classical group.

In SSH the client's own list decides which key exchange is used, so the order
the server lists its algorithms in does not change the outcome, and the report
does not call it a preference.

The report goes on to list cipher suites, signature schemes,
certificates, and anything that went wrong during the scan.

A server can only sign with the key in its own certificate, so the signature
schemes it accepts depend on that certificate. A post-quantum signature
(ML-DSA) needs a post-quantum certificate. A sentence under the **Signature
schemes** heading says whether one was presented. A classical certificate
does not affect harvest now, decrypt later (HNDL): only the key exchange
does, so the readiness answer ignores certificates.

Under the cipher suites of each version the report says
whether the server **enforces its own order** (then the list is its
preference) or **follows the client's order**. In that case the list is the order
clavesight offered them in, which is best first, as a careful client would
(strong authenticated encryption before CBC and weak suites, forward secrecy
before key transport, AES-256 and ChaCha20 before AES-128), so it shows
what such a client is given and says nothing about the server's own
preference. To tell, clavesight offers the suites once more in the reverse
order, which costs one more connection per version. With fewer than two
suites there is nothing to say.

The key exchange groups (and TLS 1.2's curves) get the same check. If the server
enforces its own order, the groups are listed in that order, and if it ranks a
classical group such as x25519 above a post-quantum one it also accepts, the
summary says so: a client that offers both is likely to be given the classical
group, so the post-quantum group protects nothing. If the server follows the
client's order, a client that puts the post-quantum group first gets it, and
the groups are shown in the order clavesight offers them: post-quantum first,
then the sound classical groups, then the weak and obsolete ones. The
**compliant findings** and **non-compliant findings** at the top are the
summary to read first: what is already good, then what needs to change.

### Useful options when scanning

| Option | What it does |
| --- | --- |
| `-protocol tls` | Skip the automatic detection and use this protocol (see [Protocols](#protocols) for the names). |
| `-sni www.example.com` | TLS only: the server name to ask for. Use it when scanning by IP address, so the server picks the right certificate. |
| `-timeout 10s` | How long to wait for each connection and reply (default `5s`). Raise it for slow or distant servers. |

---

## Choosing the output: text, Markdown, HTML, JSON or CBOM

| Option | Output |
| --- | --- |
| (none) | A readable text report, as above. |
| `-format markdown` | The same report as Markdown, to paste into a ticket, a wiki or a pull request. Headings, tables and lists, with everything taken from the server escaped so it cannot add links, images or HTML. Verdicts have a symbol: ✅ recommended or protected, ⚠️ acceptable or partly protected, ❌ **non-compliant** or **exposed**, ❓ **unclassified** or **unknown**. Each line of the compliant and non-compliant findings starts with the symbol of its verdict. The host report starts with a table of contents linking to each section (the links work on GitHub, GitLab and most Markdown viewers). With several targets or clients it is one document, like `-format html` (see below). |
| `-format html` | The same report as one web page, for a browser or an email attachment. A single file with its styles inside, no scripts and no links to anywhere else, so it opens anywhere without a server or internet connection. Verdicts are coloured (green, amber, red), with the word still there, and so are the bullet points of the compliant and non-compliant findings. The host report's page starts with a table of contents linking to each section. Long paths in a table wrap at their folders, so the table fits the window. Printed, a page comes out landscape, with smaller tables whose column names repeat on each page. Printing keeps the colours. With several targets (`-targets`) or clients (`-listen -count`), it is one page: an overview table first, with each one's two summary lines and a link to its report, then the reports in the list's order (see [Scanning many servers](#scanning-many-servers)). The [readiness report](#post-quantum-readiness-report)'s web page is different: it has a script of its own, for searching and sorting. |
| `-format json` | The full report as JSON, for other programs to read. |
| `-format cbom` | A CycloneDX 1.7 CBOM: the standard format for an inventory of cryptography. It holds all the cryptography the scan saw, not only what matters for post-quantum readiness, so the same results can answer other questions later. For example, each TLS cipher suite points at its parts (its cipher such as AES-128-GCM, its MAC such as HMAC-SHA-1 or, for GCM, CCM and ChaCha20-Poly1305, its key derivation such as HKDF-SHA-256, and RSA key transport when it uses it), so a question such as "which servers still use 3DES?" can be answered from the CBOM. The CBOM holds facts only: what was found, and each algorithm's strength from published tables (below). The policy's verdicts (acceptable, non-compliant ...) and the post-quantum readiness answers are opinions, so they are in the reports (text, JSON, HTML) and not in the CBOM: a system that reads the CBOM can apply its own policy, and a CBOM made from scans run with different policies is not a mixture of their verdicts. Each algorithm and key also has its registered object identifier (`oid`, such as 2.16.840.1.101.3.4.1.46 for AES-256-GCM) where one names it exactly; where none does (hybrid groups such as X25519MLKEM768, elliptic curve Diffie-Hellman, AES in CTR mode, shortened MACs such as hmac-sha1-96, OpenSSH's own chacha20-poly1305) it is left out rather than guessed. Each public-key algorithm has its strength against a quantum computer (`nistQuantumSecurityLevel`: 0 for RSA, elliptic curves and Diffie-Hellman, which a quantum computer could break, and the NIST category from FIPS 203 and 204 for ML-KEM, ML-DSA and hybrids with them). Each algorithm has its strength against today's computers (`classicalSecurityLevel`, in bits, from NIST SP 800-57 Part 1: 112 for 3DES and RSA 2048, 128 for AES-128, P-256 and ML-KEM-512, 256 for AES-256; a signature takes the weaker of its key and hash, a hybrid key exchange the stronger of its parts) and its family (`algorithmFamily`, such as AES, SHA-2, ECDH, ML-KEM, HMAC or HKDF, from CycloneDX's list). The level is left out where NIST gives none or the algorithm is broken (MD5, SHA-1, RC4) and for MACs and key derivations; the family is left out where CycloneDX's list has none (RSA, hybrid groups). A tool that reads only CycloneDX 1.6 may refuse it: 1.7 renamed the links between components (`relatedCryptographicAssets`) and the curve field (`ellipticCurve`). |
| `-compact` | With `-format json` or `-format cbom`: the JSON on one line instead of indented. |

```sh
clavesight -format markdown example.com 443 > example.md
clavesight -format html example.com 443 > example.html
clavesight -format json example.com 443 > example.json
clavesight -format cbom example.com 443 > example.cbom.json
```

### The JSON report: facts and verdicts

The JSON report has two layers. Everything outside `verdicts` is what the
scan saw: the algorithms offered, the certificates, the software found.
`verdicts` is what the security policy says about it:

```json
{
  "target": { "host": "example.com", "port": "443" },
  "tls": { "key_exchange": { "tls13_groups": [ { "name": "X25519MLKEM768" } ] } },
  "verdicts": {
    "policy": { "name": "clavesight built-in policy", "source": "built-in" },
    "tls": {
      "items": [
        { "part": "tls13_group", "item": "X25519MLKEM768", "classification": "recommended" }
      ],
      "compliant": ["TLS 1.3 key exchange group: X25519MLKEM768 (recommended)"],
      "non_compliant": [],
      "not_covered": []
    }
  }
}
```

Each entry of `items` says what it judges: `part` is the list it is in
(`protocol_version`, `cipher_suite`, `tls13_group`, ...) and `item` is its
own identity there (an algorithm's name, a cipher suite's version and name, a
certificate's SHA-256 fingerprint, a file's path). Something the policy did
not judge has no entry. `notes` holds the policy's own notes, such as what
"quantum-vulnerable" means.

A server's or client's report has one judgement for each protocol under
`verdicts` (`tls`, `ssh`, `ike`, ...), and the policy's name beside them. A
scan inside it (after a redirect, or over QUIC) has its own `verdicts`. A
host report has a single judgement, with `items`, `non_compliant`,
`not_covered`, `notes` and the policy's name directly under `verdicts`.

For example, to list what is non-compliant on a server with
[jq](https://jqlang.org):

```sh
clavesight -format json example.com 443 | jq -r '.verdicts.tls.non_compliant[]'
```

Up to version 0.4.0 the JSON gave each item's `classification` and `reason`
beside its facts, with `policy`, `compliant`, `non_compliant` and
`not_covered_by_policy` in each part of the report. Programs that read those
need changing.

`-format` takes `text` (the default), `markdown`, `html`, `json` or `cbom`;
the readiness report (`-from`, below) can also be `csv`. Capitals are
allowed (`-format JSON`).

Reports go to the screen (standard output). Progress messages and errors
go to standard error, so they never end up in a saved report.

**Session features (JSON and CBOM only).** For a TLS server the scan
also records properties of the connection that are not algorithms. They
are not shown in the readable reports and not rated by the policy:

| Feature | Why it matters |
| --- | --- |
| Extended master secret | ties the keys to the whole handshake (stops the "triple handshake" attack) |
| Secure renegotiation | stops an attacker adding their own data in front of a client's |
| Encrypt-then-MAC | for CBC suites, checks data before decrypting it (stops padding attacks such as Lucky Thirteen); left out when the server has no CBC suites |
| Compression | should be `none`: DEFLATE inside TLS leaks secrets (CRIME) |
| Session tickets | convenient for resuming, but a stolen or never-changed ticket key undoes forward secrecy |
| OCSP stapling | the server sends a recent "not revoked" answer with its certificate |

All but OCSP stapling belong to TLS 1.2 and older, and are tested with the
newest of those the server accepts (TLS 1.3 always has the first three,
forbids compression and hides its tickets). This takes one more
connection, which offers DEFLATE compression alongside none, and only
the server's CBC suites when it has any. OCSP stapling comes from the
ordinary connection the scan makes for the certificate, in any version.
In JSON they are under `session_features` (`true`/`false`; a feature
that could not be tested is left out), with `tested_with` and
`ocsp_tested_with` naming the versions. In the CBOM they are properties
(`clavesight:extended-master-secret` and so on, `yes` or `no`) of the
protocol component for that version. For a client in listening mode
they say what its ClientHello asked for (`offered` or `not offered` in
the CBOM), including which compression methods it offered. QUIC and VNC
scans make a single handshake, so they record only OCSP stapling.

---

## Protocols

Most protocols are detected automatically. Where detection relies only
on the port number, or the server uses an unusual port, give
`-protocol`.

| What | `-protocol` | Detected automatically |
| --- | --- | --- |
| TLS (HTTPS, LDAPS, IMAPS, SSL VPN portals, and anything else that starts with TLS) | `tls` | yes (the default when nothing else matches) |
| SSH | `ssh` | yes, from its greeting |
| SMTP, IMAP, POP3, FTP with STARTTLS | `smtp`, `imap`, `pop3`, `ftp` | yes, from their greetings |
| MySQL / MariaDB | `mysql` | yes, from its greeting |
| LDAP StartTLS | `ldap` | on ports 389 and 3268 |
| RDP (Remote Desktop) | `rdp` | on port 3389 |
| PostgreSQL | `postgres` | on port 5432 |
| SQL Server | `mssql` | on port 1433 |
| XMPP (clients) | `xmpp` | on port 5222 |
| XMPP (server to server) | `xmpp-server` | on port 5269 |
| NNTP (news) with STARTTLS | `nntp` | yes, from its greeting |
| ManageSieve (mail filters) with STARTTLS | `managesieve` | yes, from its greeting |
| LMTP (mail delivery to mailboxes) with STARTTLS | `lmtp` | yes if the greeting says LMTP, and on port 24 |
| IRC with STARTTLS | `irc` | yes, from its greeting (a NOTICE), and on port 6667 |
| IKEv2 / IPsec VPN (UDP) | `ike` | on ports 500 and 4500 |
| QUIC, such as HTTP/3 (UDP) | `quic` | no: give `-protocol quic` |
| DTLS (TLS over UDP): CoAP, RADIUS, SNMP, some VPN data channels | `dtls` | on UDP ports 5684, 5683, 2083 and 10161, but only if nothing answers on that TCP port first |
| Oracle Net (detection only) | `oracle` | on port 1521 |
| PPTP VPN (detection only) | `pptp` | on port 1723 |
| VNC remote desktop | `vnc` | yes; silent servers on ports 5900 to 5909 |
| OpenVPN (UDP or TCP) | `openvpn` | on port 1194. If nothing there answers as OpenVPN, the server is detected as on any other port, unless `-openvpn-key` was given |

Some notes:

- `dtls` finds the DTLS versions (1.0, 1.2 and 1.3) the server accepts, and
  for DTLS 1.0 and 1.2 the cipher suites, curves, signature schemes and
  certificate, as a TLS scan does. DTLS 1.3's certificate is encrypted and
  is not read. Pre-shared-key (PSK) cipher suites are offered too (common with
  CoAP). A server that accepts only plain PSK suites has no certificate and no
  public-key cryptography, and the report says so in its notes; the secret
  itself cannot be seen. The PSK suites with a Diffie-Hellman exchange
  (`ECDHE_PSK`, `DHE_PSK`) are listed with their curves and prime sizes, as
  for any other ECDHE or DHE suite, and a server that accepts one is not
  reported as having no public-key cryptography.
  Some VPN servers (ocserv, tried) answer their DTLS port only to a client
  that has already logged in over TCP; the scan then finds nothing.
  The report's headings say "DTLS", and sections with nothing to show for
  DTLS 1.3 are left out. In a CBOM the protocol type is "other", because
  CycloneDX has no DTLS type; each component is named "DTLS 1.2" and so on.
  A server that answers a refused offer with silence, not an alert, makes the
  scan slower: each such check waits about a second and a half on a nearby
  server (more if it is far away, never more than `-timeout`), so a typical
  scan takes 10 to 15 seconds (a probe that gets no answer is made twice
  before it counts as refused, so that one lost packet does not hide a cipher
  suite or version). On a network that loses a lot of packets a scan can still
  miss some results.
- `xmpp-server`, `nntp`, `managesieve`, `irc` and `lmtp` are for scanning
  servers only; listening mode (`-listen`) does not understand their clients.
  NNTP's STARTTLS is offered by the reader service (`nnrpd`), not by INN's
  feed port.

- **VNC** reports each security type the server offers, with the RSA key or
  Diffie-Hellman size where the server reveals it. No password is sent. VNC
  servers block addresses that connect repeatedly without logging in
  (TigerVNC after 5 times), so TLS is not scanned in full: one handshake
  shows the version, key exchange, cipher suite and certificate the server
  chose. Anonymous TLS types are listed but not examined. A scan makes one
  or two connections, so scanning a server several times in a row can get
  you refused for a while.
- **QUIC** (HTTP/3, DNS over QUIC, SMB over QUIC) is not found by
  guessing: give `clavesight -protocol quic example.com 443`. A web server
  that advertises HTTP/3 has its QUIC service scanned as part of the HTTPS
  scan (see [HTTP/3](#http3)). The QUIC report shows the certificate and
  which of these key exchange groups are accepted: X25519MLKEM768,
  SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384 and P-521. It
  shows only the cipher suite the server picked, and no signature schemes.
  The service is named after the protocols the server accepts; a port can
  have several (IIS and SMB over QUIC on Windows). If nothing answers as
  QUIC, one DTLS hello is sent to the same port, because UDP 443 is used
  for DTLS too (a TURN relay for video calls, for example). If a DTLS
  server answers, the port is scanned as DTLS and the report says why; if
  not, the report says neither answered. An SSL VPN's DTLS channel
  (Cisco AnyConnect, ocserv, Fortinet) answers only clients that have
  logged in, so it stays silent: its keys are agreed over TLS on the VPN's
  TCP port, which is the one to scan. The DTLS check costs one more wait
  for the timeout, and only on a silent port. QUIC advertised by a web
  server is not checked for DTLS.
  If ML-KEM offers get no answer, readiness is "unknown": a server or
  firewall may be mishandling their larger first message (for nginx, check
  that `listen ... quic` has `reuseport`).
- **IKEv1** is reported as enabled and non-compliant only if the server
  accepts an IKEv1 offer; its algorithms are not listed. A server that
  answers IKEv1 but accepts nothing is reported as such, without being
  marked: IKEv1 may be switched off. IKEv2 is reported the same way when
  every IKEv2 offer is refused, as by a server set up for IKEv1 only.
- **SQL Server** is scanned in both of its TLS modes (the usual one and
  strict TDS 8.0), each in its own section of the report.
- **Oracle Net** on port 1521 and **PPTP** are only detected. Neither
  offers modern public-key cryptography to list, so each is reported as
  non-compliant as a whole.
- **OpenVPN** gets a full TLS scan of its control channel, over UDP first
  and else TCP; no login is needed. Over UDP a refused offer is met with
  silence, so the scan takes about 25 seconds on a nearby server, more on a
  distant one (TCP: under a second). On other
  ports give `-protocol openvpn`.
- **OpenVPN with `tls-auth` or `tls-crypt`:** such a server ignores anyone
  without its shared key ("no OpenVPN reply"). Give the key file with
  `-openvpn-key ta.key`; which of the two it is, the digest and the key
  direction are worked out by trying them. The key is only used to talk to
  the server and is never put in a report. `tls-crypt-v2` is not supported.
  In a list of targets, each OpenVPN server can have its own key file with
  `openvpn-key=` on its line (see [From a list](#from-a-list)).

[PROTOCOLS.md](PROTOCOLS.md) says which protocols have been tested
against which real products, and what is not supported (WireGuard,
listening mode for QUIC and DTLS clients).

---

## Security policies

The built-in policy is a **post-quantum policy**: it asks "will this survive
a quantum computer?" as well as "is this still considered sound?". So:

- **Classical public-key cryptography is non-compliant**, whatever its size:
  RSA, ECDSA, Ed25519 and Ed448, elliptic-curve and finite-field
  Diffie-Hellman (X25519, P-256, P-384, ECDHE, DHE and so on). A quantum
  computer running Shor's algorithm breaks them all, and a bigger key does
  not help. The reason is the same, and short, wherever it appears
  (whether a key exchange, a curve, a key size or a signature):
  "quantum-vulnerable": broken by a quantum computer (Shor's algorithm);
  replace key exchange with ML-KEM, and signatures and certificates with
  ML-DSA or SLH-DSA. The JSON report of a scan that uses the word has this
  explanation among its verdicts' notes; the text, Markdown and web page reports
  leave it out.
- **A hybrid key exchange passes.** X25519MLKEM768 and the other groups that
  pair a classical exchange with ML-KEM (and SSH's `sntrup761x25519-sha512`
  and `mlkem768x25519-sha256`) stay safe if either half holds, so the
  classical half does not count against them. A weak classical half
  (P-224, say) still does, and so does a plain X25519 with nothing beside it.
  For IKE, a server or client that accepts a post-quantum exchange is
  treated as a hybrid, even if that exchange is optional.
- **The keys of root certificate authorities are acceptable**, as long as they
  are of a sound size (RSA of 2048 bits or more, or an ordinary curve): the
  public trust stores have no post-quantum roots yet, and replacing a root is
  the certificate authority's job, not yours. Server certificates and
  intermediate certificates are not excused.
- **Software that cannot use post-quantum cryptography is non-compliant**
  (host scan): a library, Java, Go program or SSH client with no ML-KEM is
  not acceptable under a post-quantum policy, however recent. The keys of
  root certificate authorities (above) are the one exception.
- **TLS 1.2 and DTLS 1.2 are non-compliant** ("no post-quantum key exchange"): they cannot carry ML-KEM, so a
  server that only does TLS 1.2 can never be post-quantum. Only TLS 1.3 (DTLS
  1.3) can. A server that offers both is still marked, because the older
  version stays open to clients (and attackers) that choose it.
- **Post-quantum algorithms** (ML-KEM, ML-DSA, SLH-DSA) are recommended,
  except the lowest signature levels, ML-DSA-44 and the 128-bit SLH-DSA sets
  (`SLH-DSA-SHA2-128s` and the like), which are acceptable. All twelve
  SLH-DSA parameter sets are named as OpenSSL names them
  (`SLH-DSA-SHA2-192f`, `SLH-DSA-SHAKE-256s`...); a policy file that uses
  SPHINCS+, the pre-standard version, gets a warning.
- **Symmetric cryptography** keeps its ordinary rating, except that AES-128 is
  *acceptable* instead of recommended: Grover's algorithm halves the strength
  of a symmetric key, so AES-256 is preferred. TLS 1.3 requires AES-128 suites,
  so that is not worse than acceptable. It is rated wherever it appears: TLS
  cipher suites, IKE's encryption and integrity, and SSH's ciphers and MACs
  (UMAC-64 and UMAC-128 are acceptable, HMAC-SHA-1, HMAC-MD5 and HMAC-RIPEMD-160
  non-compliant). SSH compression is listed but not rated: it is not
  cryptography.
- Everything deprecated or weak (SHA-1, 3DES, TLS 1.0, RSA key transport,
  RSA of 1024 bits...) is non-compliant, as before.

Almost every server on the internet today therefore has non-compliant
findings, and that is the point: they are the places that will need to change.

To stop a good server showing a wall of red beside its one hybrid group,
the summary at the top of a report puts the findings of one kind that fail
for the same reason on one line: every x25519 or P-256 group the server also
accepts, every ECDHE cipher suite, every RSA signature scheme. Which classical
public-key parts an item uses (ECDHE and RSA, or DHE and RSA) does not split
a line, since the fix is the same, so the reason is given simply as
"quantum-vulnerable". A finding that fails for another reason as well (a small
key, SHA-1, no forward secrecy) is on a line with the others that share that
reason, apart from the rest, because it needs a different fix. A line for
more than one item starts with how many there are; for example
`2 TLS 1.2 cipher suites: TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
TLS_DHE_RSA_WITH_AES_256_CBC_SHA (quantum-vulnerable; HMAC-SHA-1: deprecated)`.
Each item in the full report, the JSON and the CBOM still has its own
verdict.

The **compliant findings**, above them, are grouped in the same way, the
recommended ones first and then the acceptable ones, so the report shows
what is already good before what needs to change. Each line says which of
the two it is, and why something is only acceptable:
`TLS 1.3 cipher suite: TLS_AES_128_GCM_SHA256 (acceptable; AES-128: Grover's
algorithm halves its strength, so AES-256 is preferred)`. The JSON report has
both lists among its [verdicts](#the-json-report-facts-and-verdicts), as
`compliant` and `non_compliant`.

Both lists are in a fixed order: each kind of thing together (encryption,
key exchange, cipher suites and so on), and within a kind best first, in
the order clavesight itself would offer them. They do not follow the order
the server or client sent, so two reports can be compared line by line.
That order is a fact about the other side, and the report's detail
sections keep it: a server's preference where it enforces one, a client's
offers (such as an IKE client's proposals) as the client sent them.
Whether a system could move at all is the separate readiness answer (see
[Post-quantum readiness report](#post-quantum-readiness-report)). If you need
to accept classical cryptography for now, change the policy (below).

Every algorithm is broken down into its building blocks ("primitives"),
for example `ecdsa_secp256r1_sha256` into ECDSA, P-256 and SHA-256. The
policy classifies each primitive, and an algorithm gets the **worst**
classification of its primitives.

Some names say more than the protocol means. In TLS 1.2 the three ECDSA
signature schemes named after a curve (`ecdsa_secp256r1_sha256`,
`ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512`) only mean "ECDSA
with this hash", and the curve is that of the certificate's key; only
TLS 1.3 ties them to the curve. In the TLS 1.2 list they are therefore shown
with the key that actually signed, such as
`ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, using the server's P-384 key)`
(primitives ECDSA, P-384, SHA-256): the name is the protocol's, and the
brackets say what it means here. A client in listening mode that does not offer
TLS 1.3 gets `ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, on any curve)`,
with no curve. A policy
`algorithms` rule for one of these must use the name as shown.

The built-in policy follows current RFCs, NIST's post-quantum standards and
common guidance; review it against your organisation's own standard.

To see the built-in policy, which is also a starting point for your own:

```sh
clavesight -write-policy > my-policy.json
```

To scan with your own policy:

```sh
clavesight -policy my-policy.json example.com 443
```

A policy file does not have to repeat the whole built-in policy. With
`"extends_default": true` it lists only the changes. This one allows
elliptic-curve key exchange for now, for an organisation that has not started
its migration, while certificates (which use ECDSA or RSA) stay non-compliant:

```json
{
  "name": "Built-in policy, allowing elliptic-curve key exchange for now",
  "version": "2026-12-11",
  "extends_default": true,
  "primitives": {
    "X25519": { "classification": "acceptable", "reason": "allowed until our migration" },
    "P-256":  { "classification": "acceptable", "reason": "allowed until our migration" },
    "P-384":  { "classification": "acceptable", "reason": "allowed until our migration" },
    "ECDHE":  { "classification": "acceptable", "reason": "allowed until our migration" }
  }
}
```

To make an exception for one algorithm, add an `algorithms` section. It
is keyed by protocol (`tls`, `ssh`, `ike`, `oracle`, `pptp`, `vnc`, and `host`
for libraries found by `clavesight host`), then by the algorithm's name
as shown in the report:

```json
  "algorithms": {
    "tls": {
      "SecP256r1MLKEM768": { "classification": "acceptable", "reason": "hybrid, allowed during migration" }
    }
  }
```

### Rules for one use

A `uses` section classifies a primitive differently for one way of using
it, and leaves the general rule in force everywhere else. There are
these uses:

| Use | Covers |
| --- | --- |
| `key-exchange` | TLS groups and curves, DHE primes, SSH key exchange, IKE groups |
| `end-entity` | the server's own certificate key, the signatures it makes in the handshake (TLS signature schemes), SSH host keys and host key algorithms |
| `certificate-authority` | all certificate authorities: what the two below cover, and the schemes a client accepts in certificates |
| `certificate-authority-root` | the key in a root certificate (self-signed, whether the server sent it or it came from the trust store), and OpenSSH certificate authority keys |
| `certificate-authority-intermediate` | the key in an intermediate certificate and the signature on it (a cross-signed root that a server sends in its chain counts as an intermediate there) |
| `hybrid-classical` | the classical half (X25519, P-256 and so on) of a hybrid key exchange such as X25519MLKEM768, which the built-in policy accepts (see above). Used only when the key exchange also contains ML-KEM or sntrup761 |
| `software-signing` | the keys a machine trusts to sign the software it installs or starts: package-signing keys (apt, rpm, FreeBSD's pkg) and Secure Boot's keys (host scan). Like a root's key, only its publisher can replace it, so the built-in policy accepts RSA of 2048 bits or more and elliptic curves here |

The most specific rule wins: a rule under `certificate-authority-root`
applies to roots, then one under `certificate-authority`, then the
general rule. Roots and intermediates can therefore be treated differently,
for example to accept the roots of the trust store (the built-in policy
does) but hold roots you operate yourself to a larger key:

```json
  "uses": {
    "certificate-authority-root": { "RSA-2048": { "classification": "non-compliant", "reason": "root keys of 3072 bits or more" } }
  }
```

Each certificate is classified, key and signature, by the role it plays
in the chain: the server's own certificate as `end-entity`, the others
as intermediate or root. A root's signature on itself is never
classified (see below), so a root self-signed with SHA-1 is not flagged,
while an intermediate it signed with SHA-1 is, and one it signed with
SHA-256 is not.

Cipher suites, protocol versions and libraries have no use, so only the
general rules apply to them. This policy also refuses P-256 root certificates,
which the built-in policy accepts:

```json
{
  "name": "Built-in policy, also refusing P-256 roots",
  "extends_default": true,
  "uses": {
    "certificate-authority-root": {
      "P-256": { "classification": "non-compliant", "reason": "P-256 root keys are being phased out" }
    }
  }
}
```

A certificate's signature algorithm, such as ECDSA with SHA-256, does not
say which curve signed it. clavesight therefore finds the certificate
that did (by checking the signature), and shows the signature with its
key, for example `ECDSA with SHA-256 by ECDSA P-256` (the CBOM uses the
shorter `ECDSA-SHA256 by ECDSA P-256`). The signing key itself
is classified once, on its own certificate under its own role, not again
in every signature it made: a flagged intermediate is reported once, on its
own certificate, and not again on each server certificate it signed.

Servers rarely send their root certificate. While checking the chain,
clavesight finds the root in the scanning machine's trust store and
adds it to the chain, marked "root from this machine's trust store, not
sent by the server", so its key is classified too. Another machine may
trust a different root for the same chain.

Each certificate also shows **Issuer found**: which certificate issued
it, and how that was decided ("signature checked", or, for SHA-1
signatures that Go will not check, "issuer name and key identifier"),
or "no" when the issuer was neither sent nor in this machine's trust
store. **Key identifiers** lists the certificate's subject key
identifier and the authority key identifier naming its issuer's key. In
the CBOM, each certificate has a `clavesight:issued-by` property and a
`dependencies` entry pointing at its issuer.

The JSON report and the CBOM also keep **everything else the
certificate says**, so it can be looked at later without scanning
again. That applies to the server's certificate and to each one in its
chain. The text, Markdown and web reports do not show these details.

- **In the JSON report:** each certificate has a `details` object. It
  holds the certificate's version; its key usage and extended key usage;
  its basic constraints (whether it is a certificate authority, and its
  path length limit); its IP addresses, email addresses and URIs; and
  where to check it (OCSP servers, issuer certificate addresses, CRL
  distribution points). It also holds its policies, its Certificate
  Transparency timestamps (log and time), and the list of its extensions
  (number, name and whether critical). Last come the SHA-256 hash of the
  certificate without its signature, and the whole certificate itself
  (`der_base64`, which `base64 -d` turns back into a file that
  `openssl x509 -inform der -text` reads). Each certificate in the chain
  also has its serial number and start date.
- **In the CBOM:** each certificate has its `serialNumber`, its
  `fingerprint` (as CycloneDX 1.7 defines it: the SHA-256 hash of the
  certificate without its signature; the usual fingerprint, of the whole
  certificate, is in `hashes`) and its `certificateExtensions`, in the
  certificate's own order. The values are written as OpenSSL writes
  them, for example `CA:TRUE, pathlen:0` or
  `DNS:example.com, IP:192.0.2.1`, with the word `critical;` in front of a
  critical extension. An extension CycloneDX does not name is listed by
  its name and number, without its value. The whole certificate is in
  the `clavesight:certificate-der-base64` property, so nothing is lost.

Keeping the whole certificate adds one or two kilobytes per certificate
to each result, so a results file grows faster than before.

`clavesight host` keeps the same details for the machine's own
certificates and their chains, and for the trust store's roots that are not
in the system's own list (a private CA, or a certificate that is not a CA at
all). A root that is in the list is public and its fingerprint names it
exactly, so its details are left out: keeping hundreds of them would add
hundreds of kilobytes to every result for nothing.

The signature on a **self-signed certificate** (a root, or a server
certificate that signs itself) is not classified: it is trusted because
it is in a trust store, not because of its signature, so for example a
SHA-1 signature on a root does no harm. Its key is still classified.

These rules catch mistakes:

- A primitive the policy does not mention is reported as
  **unclassified**, so gaps in a policy show up.
- A misspelt setting in the file is an error rather than being silently
  ignored.
- Primitive names are matched loosely: capitals, hyphens, underscores,
  dots and spaces do not matter, so `p256`, `P_256` and `P 256` all mean
  `P-256`, and `sha_256` means `SHA-256`. Other common names for the same
  thing work too: `secp256r1` and `prime256v1` for `P-256`, `ffdhe2048`,
  `modp2048` and `dh2048` for `FFDH-2048`, `TDES` for `3DES`, `SHA2-256`,
  `curve25519`, `TLSv1.2` and a few more (the list is in
  `policy/aliases.go`). Reports always show the usual name. If one section
  names the same primitive twice, under any two of its names (`P-256` and
  `p256`, or `P-256` and `prime256v1`), the file is refused, because it is
  not clear which rule is meant. `Kyber768` and `Dilithium3` are not
  accepted for `ML-KEM-768` and `ML-DSA-65`: they are the pre-standard
  versions, which differ from the final ones, so they give the warning below,
  with a hint.
- A primitive name that clavesight never reports, such as `P-257`, gives a
  warning before the scan, because a rule for it could never apply:

  ```text
  warning: policy file my-policy.json: primitive "P-257" under "primitives" is not one clavesight reports, so that rule never applies
  ```

  The scan still goes ahead. `clavesight -write-policy` lists every name
  clavesight reports.
- Names under `"algorithms"` (a TLS cipher suite, an SSH key exchange, an
  IKE transform...) are matched exactly against what the report shows, with
  the same leniency about capitals, hyphens and underscores
  (`tls_aes_128_gcm_sha256` works). A name that is not one clavesight knows
  but is one or two characters from one that it does gets a warning with the
  suggestion, because the rule would not apply:

  ```text
  warning: policy file my-policy.json: tls algorithm "TLS_AES_128_GCM_SHA25" under "algorithms" is not a name clavesight reports, so that rule applies only if a server uses exactly that name (did you mean "TLS_AES_128_GCM_SHA256"?)
  ```

  A name that is not close to any known one is left alone without a warning,
  since a server can offer an algorithm clavesight has never seen and a
  policy may name it on purpose. The `host` names (libraries and checks) are
  not checked when the file is loaded; `-check-policy` (below) finds them.

To find rules in your policy that do nothing, such as a misspelt name that
the warnings above let through, check it against a results file (one written
with `-save`):

```sh
clavesight -policy my-policy.json -check-policy results.jsonl
```

This classifies the newest saved result of every server, client and host
again with your policy and lists the rules of your file (not the built-in
ones it extends) that decided nothing: no result used that name, or a more
specific rule always took its place. It is a prompt to look, not a list of
mistakes: a rule for something these results do not show is listed too. Add
`-site name` to use one site's results only.

---

## HTTPS redirects

After a TLS scan, clavesight makes one ordinary web request to the
server. If the page redirects visitors elsewhere, the report says where.
This is common with VPN portals that send users on to a gateway. Three
kinds of redirect are found:

- an HTTP redirect;
- a meta refresh tag in the page;
- a simple JavaScript redirect in the page. The JavaScript is never run;
  the page is only searched for it.

By default (`-redirect-check auto`) the request is made only on the ports
where web servers and VPN portals usually listen: 443, 444, 4433, 4443,
8443, 9443 and 10443. A service of another kind on an unusual port, such
as syslog, a message broker or a printer, may log or print a web request
that it does not understand. On any other port the report says that the
request was not made, so a missing redirect is not mistaken for "there is
none". The request is also never made on ports that normally carry
something else, such as mail, LDAPS, syslog (6514), MQTT (8883), AMQPS
(5671), Redis (6379, 6380), MongoDB (27017) and SNMP (10161, 10162), and
there the report says nothing.

To choose yourself:

```sh
clavesight -redirect-check on vpn.example.com 7443    # a VPN portal on an unusual port
clavesight -redirect-check off -targets servers.txt   # never make the request
```

`on` makes the request on every port, whatever it is. `off` never makes it.
With a list of targets, the choice applies to every target, unless a line
has its own `redirect-check=` (see [From a list](#from-a-list)).

The server the user ends up on may support different cryptography from
the first one. To scan it too:

```sh
clavesight -follow-redirects vpn.example.com 443
```

Only redirects within the same domain are followed (`vpn.example.com`
may lead to `gw2.example.com`, but not to another company's server), at
most three in a row. "The same domain" means the part of the name that one
owner registered, such as `example.de` or `example.co.uk`, as given by the
[Public Suffix List](https://publicsuffix.org) built into the program. The
list includes many shared hosting providers, so a redirect from one
customer's name to another's (`one.herokuapp.com` to `two.herokuapp.com`)
is not followed. For a provider that is not on the list it would be.
Each redirect target's report appears below the
first one, and in the same CBOM.

---

## HTTP/3

A web server tells browsers that it also speaks HTTP/3 with an `Alt-Svc`
header in its answer, such as `Alt-Svc: h3=":443"`. HTTP/3 runs over QUIC
(on UDP), and QUIC has its own TLS 1.3 handshake, which can offer different
key exchanges from the ordinary HTTPS one: a browser that has seen the
header may use either. When the web request described above finds the
header, clavesight scans the QUIC service too, as part of the same scan:

- the QUIC report appears after the HTTPS request, under its own banner;
- the two summary lines at the top cover both. When the two agree, the
  lines are as for HTTPS alone; when not, each line takes the weaker
  answer and names both, for example `partly protected (TLS protected,
  QUIC exposed)`;
- the readiness report (`-from`) gives the QUIC service a line of its own,
  `www.example.com:443, QUIC on UDP port 443`, after the server's line.
  If the same QUIC service was also scanned on its own (a
  `protocol=quic` line, as `nmap-to-list` writes for UDP port 443), only
  that scan's line is shown, so the service is not listed twice. The
  results file keeps both scans, as they were made;
- the CBOM holds both, with the QUIC protocol named `TLS 1.3 (QUIC on
  www.example.com UDP port 443)`.

The server advertises the service itself, so nothing is guessed, and no time
is spent waiting on a UDP port that may be silent. If the header names
another server (`h3="quic.example.com:443"`), it is treated like a redirect:
scanned only with `-follow-redirects`, and only within the same domain.
Otherwise the report says how to scan it separately.

To leave the QUIC service out:

```sh
clavesight -quic-check off www.example.com 443
```

In a list of targets, `quic-check=off` on a line leaves it out for that
server only. The header is only seen when the web request is made (see
`-redirect-check` above).

---

## Scanning many servers

### From a list

Put one target per line in a text file:

```text
# Comments start with #; blank lines are ignored.
www.example.com 443
mail.example.com:587 protocol=smtp
192.0.2.10 443 sni=www.example.com
[2001:db8::1]:22
10.0.0.5 443 site=london
vpn.example.com 1194 openvpn-key=/etc/keys/vpn.key
vpn2.example.com 1194 openvpn-key="C:\Keys\Head Office\ta.key"
slow.example.com 443 timeout=30s
vpn.example.com 7443 redirect-check=on
shop.example.com 443 quic-check=off
```

The settings `protocol=`, `sni=`, `site=`, `openvpn-key=`, `timeout=`,
`redirect-check=` and `quic-check=` apply to that line only, and override
the command-line options. A value that contains spaces goes in double quotes, as in the
`openvpn-key=` line above.

`timeout=` is a length of time above zero, such as `10s` or `1m30s`: give it
to a slow or distant server without slowing the whole list (`-timeout`).
`redirect-check=` is `auto`, `on` or `off`, as for `-redirect-check`: use
`on` for a web server on an unusual port. `quic-check=` is `on` or `off`, as
for `-quic-check`. A mistake in any of these, or in `protocol=`, is
reported before anything is scanned.

Should a fault in clavesight stop the scan of one server, that server is
reported as failed with the words "internal error", and the rest of the list
is still scanned (listening mode likewise goes on to the next client).

`openvpn-key=` is for OpenVPN servers that use `tls-auth` or `tls-crypt`,
each of which has its own key file, so one `-openvpn-key` for the whole run
cannot fit them all. A relative path is from the folder clavesight is run in.
Every key file is read once, before any scanning starts, so a wrong path or a
damaged file is reported at once with its line number (the key itself is never
shown). The setting is an error on a line that sets another `protocol=`. Then:

```sh
clavesight -targets servers.txt
```

`-parallel` sets how many servers are scanned at once (default 4). Keep
it low: each scan makes 50 to 80 connections, and some servers block
clients that make too many. A target that fails does not stop the
others. At the end, a summary of how many targets were scanned and how
many failed goes to standard error.

Text reports are printed one after another as each scan finishes. With
`-format html` or `-format markdown` the whole list becomes one web page or one Markdown
document, printed when the last scan has finished:

```sh
clavesight -targets servers.txt -format html > servers.html
```

It starts with an overview table: one row per target, in the order of the
list, with its service and its two summary lines (harvest now, decrypt later;
post-quantum status). On the web page each target links to its full report
further down. A target that could not be scanned has a row saying why, and
no report. While the scans run, a line on standard error says which have
finished. For the readiness of a whole environment over time, save the
results with `-save` and use `-from` instead (see below).

### From nmap

clavesight does not search networks for servers itself; nmap does that
well. But "scan every port nmap found open" is more than most security
teams want: it would probe printers (which may print what is sent) and
industrial or medical equipment. For that reason clavesight does **not** scan nmap's
output directly. `clavesight nmap-to-list` turns nmap's XML output into a
plain list of targets first. Nothing is scanned at that step. You read the
list, change it if you wish, and scan that:

```sh
nmap -p 22,443,993,3389 -oX scan.xml 10.0.0.0/24
clavesight nmap-to-list scan.xml > targets.txt     # nothing is scanned yet
# read targets.txt; delete lines, or add settings such as site=london
clavesight -targets targets.txt -save results.jsonl
```

The list is also a record of exactly what was scanned, which can go with a
change request or an authorisation. To go without the pause for reading,
the steps can be joined with a pipe (the list still leaves out the ports
below): `nmap ... -oX - | clavesight nmap-to-list - | clavesight -targets -`.

What goes into the list:

- **Which ports:** every open TCP port. QUIC on UDP port 443 (written with
  `protocol=quic`; if QUIC does not answer there, the scan tries DTLS),
  and IKE on UDP ports 500 and 4500 and OpenVPN on UDP
  1194, are included too; that needs an nmap UDP scan (`-sU`, as
  administrator).
- **Which name:** if you gave nmap host names, those names are used, so
  certificates match. Otherwise the IP addresses are.
- **What nmap thought it was:** with nmap's `-sV`, the service name nmap
  guessed is added to the line as a comment, as a hint for the reader. It
  is never used to choose the protocol: clavesight detects that itself.

**Ports and services that can misbehave when probed are commented out.**
Open ports that printers, industrial control equipment and medical
equipment use, and ports nmap named as one of those services (even on an
unusual port number), are written like this:

```text
192.0.2.10 443
# 192.0.2.7 9100   # LEFT OUT: printer port: may print what is sent
```

and a warning, with the counts, goes to standard error. Review them: search
the list for `LEFT OUT`. To scan one, delete the `# ` at the start of its
line. The ports are 9100, 9101, 9102 and 515 (printers); 102, 502, 2404,
20000, 44818, 1911 and 4911 (industrial control: Siemens S7, Modbus, IEC
104, DNP3, EtherNet/IP, Niagara Fox); and 104, 11112 and 2575 (medical:
DICOM, HL7). The service names are jetdirect, printer, lpd, pdl-datastream,
modbus, mbap, s7comm, iso-tsap, dnp, dnp3, iec-104, iec104, ethernetip, enip,
fox, niagara-fox, bacnet, dicom and hl7.

This is a safety net, not a guarantee: it knows only those ports and
names. The real control is what nmap is asked to scan (its `-p` option,
and the networks it is pointed at).

A plain list can also be piped in: `cat servers.txt | clavesight -targets -`.

---

## The results file and the environment CBOM

### Keeping a history

`-save` adds every report to the end of a results file: the facts the scan
found, without the policy's verdicts (`-from` and `-check-policy` judge
every record afresh, with the policy given with `-policy` or the built-in one;
verdicts found in a file written by an older version are ignored). clavesight checks
the file can be written before it starts scanning, and creates it readable
by its owner only (permissions 0600), because it lists every server, its
weaknesses and the software on each machine. To let others read it, change
the permissions yourself; an existing file's are left alone.

```sh
clavesight -targets servers.txt -save results.jsonl
clavesight -save results.jsonl db.example.com 5432
```

The file is "JSON Lines": one complete JSON record per line. Each run
adds lines and nothing already in the file is ever changed, so the file
keeps the whole history. Each record holds:

- the full report;
- the record's format (`format`, a number) and the version of clavesight
  that wrote it (`clavesight_version`);
- when it was saved;
- which machine made it;
- the site, if one was given;
- for targets that could not be scanned, the error.

The format is chosen so that the file is safe to carry around:

- **Damage is limited.** A crash, a full disk or a USB stick pulled out
  mid-write can damage at most the last line. That line is skipped, with
  a warning, when the file is read.
- **One file collects everything.** Carry clavesight and one results
  file from machine to machine; every machine adds to the same file.
- **Other tools can read it.** Each line is ordinary JSON, so jq,
  PowerShell's `ConvertFrom-Json` or a text editor can read the file
  without clavesight.
- **Old files stay readable.** A new version of clavesight reads the files
  every earlier release wrote, and older versions read newer files as well
  as they can. From v0.5.0, if a file was written in a newer format, or
  holds something the version reading it does not know, `-from` says so in
  a warning: use the newest clavesight to read a file that several versions
  have added to. Version
  0.4.0 reading a newer file cannot answer for a machine: it says the
  machine was "scanned by an older version" and asks for another scan,
  when what is needed is a newer clavesight to read the file.

Avoid having several machines write to one file on a network share **at
the same time**. Their lines can get mixed up, and a mixed-up line is
skipped when the file is read. Scan from one machine at a time, or give
each machine its own file.

### One CBOM for the whole environment

```sh
clavesight -from results.jsonl -format cbom > environment.cbom.json
```

This builds one CBOM from the **newest** result for each server and
client in the file:

- **Servers and clients:** each one becomes a component.
- **Shared parts:** algorithms and certificates are listed once, however
  many servers use them.
- **Links:** a dependencies section links each server to the protocols
  and algorithms it uses, and each certificate to the one that issued it.
- **Chains completed by host scans:** when a server's chain stops
  without a root (typically a private CA the scanning machine does not
  trust), the CBOM looks for the issuer among the roots the host scans
  in the file found, by issuer name and key identifier (the signature
  is not checked, and the property says so).
  A match links the certificate to that root, and each host to the
  roots that scanned servers' chains lead to. This says which machines
  would trust the server, not that they connect to it.
- **Which machine each server runs on:** where a host scan shows it, the
  server (or client) is linked to the host, so a server's weakness can be
  followed to the machine's libraries. A `clavesight:runs-on` property
  says how it was matched: by an IP address the machine has, or, for
  `localhost`, by the machine it was scanned from. Both results need the
  same `-site`, or none. When several machines have the address, the one
  the scan was run from is chosen, as that is the one it reached;
  otherwise none is, and the property says why. Addresses on networks
  inside a machine (Docker's `172.17.0.1`, libvirt's, Hyper-V's internal
  switches; the host report marks them) link only when the scan was run
  from that machine. A server
  behind a load balancer or address translation cannot be matched. The
  metadata counts the servers linked, for example `2 of 5`.
- **Post-quantum readiness of the hosts:** the metadata counts the hosts
  by their answer, for example `3 hosts: 2 partly, 1 not ready` for TLS,
  and each host carries its own answer and reasons.
- **Failures:** targets whose latest scan failed are listed, so gaps are
  visible.

Older results of the same server stay in the file as history, but are
not used.

### How servers are told apart: machines and sites

A server is normally identified by its name (or address) and port.
Scanning `www.example.com 443` from two machines therefore gives one
server, and the newer result wins. Two situations need more than that.

**Local addresses depend on the machine.** `localhost`, `127.0.0.1` and
`::1` always mean "the machine I'm running on", so `localhost:443`
scanned on two machines is two different servers. Every record saves the
machine's name and a machine ID, and for local addresses the machine is
part of the server's identity. The same applies to every client in
listening mode.

The machine ID comes from the operating system: `/etc/machine-id` on
Linux, the machine GUID on Windows, the hardware UUID on Mac, the host
UUID (`kern.hostuuid`, kept in `/etc/hostid`) on FreeBSD. If none of
those can be read, it comes from a network card's address. Only a short
hash of it is saved, so a CBOM never reveals the real value. Cloned
virtual machines can share an ID; give each one a name with
`-machine lab-vm-3`.

**Private addresses are reused between sites.** `10.0.0.5` in London and
`10.0.0.5` in Leeds are different servers, even if the same laptop scans
both. clavesight cannot tell which network it is on, so you name it with
`-site` (or `site=` on a line of a targets file):

```sh
clavesight -site london -targets london.txt -save results.jsonl
clavesight -site leeds  -targets leeds.txt  -save results.jsonl
```

A record with a site is kept apart from records with other sites, or with
none. Upper and lower case are treated the same, but the spelling must
match: `london` and `ldn` count as two sites. To build the CBOM of one
site only:

```sh
clavesight -from results.jsonl -site london -format cbom > london.cbom.json
```

---

## Post-quantum readiness report

To see which systems are not ready for post-quantum cryptography, report
on a results file:

```sh
clavesight -from results.jsonl                                  # text, worst first
clavesight -from results.jsonl -format html > readiness.html    # a web page
clavesight -from results.jsonl -format csv > readiness.csv      # for a spreadsheet
clavesight -from results.jsonl -format markdown > readiness.md  # for a ticket, wiki or pull request
clavesight -from results.jsonl -site london                     # one site only
```

To see the full report of one server, client or machine in the file, as a
scan of it would have printed it, add `-target` and its name (not to be
confused with `-targets`, the list of servers to scan):

```sh
clavesight -from results.jsonl -target www.example.com:443               # text
clavesight -from results.jsonl -target web01 -format html > web01.html   # a machine
clavesight -from results.jsonl -target 192.0.2.9 -format cbom            # a client
```

The name is a server's host (or `host:port`), a client's IP address, or a
machine's name or machine ID; case does not matter. Any `-format` but `csv`
works. If the name fits none of the newest results, or more than one (the
same host on two ports), the error lists what the file holds, so you can
pick one. The report is judged afresh with `-policy`, or the built-in
policy, like every `-from` report.

(`-format json` also works.) The report uses the newest result for each server,
machine and client, and lists them as **not ready**, **partly**,
**unknown** or **ready**, with the reason:

- **Servers**: ready if they accept a post-quantum key exchange (ML-KEM,
  or for SSH also sntrup761). Oracle Net without TLS and PPTP never are.
  SQL Server is "partly" if only one of its two modes is.
- **Machines** (from `clavesight host`): the answer for its TLS and SSH
  software and its VPN settings, naming each part that is not ready: what is
  in use (listening first), then what programs on the disk need, before
  what is only on the disk. The answer for TLS and SSH software is worked
  out when the file is read, with the rules of the clavesight reading it,
  from what the scan found, so a better rule reaches machines without
  scanning them again. (The answers for each VPN connection, encrypted
  volume and certificate are still the scan's own, and so is the whole
  answer of a result saved by version 0.4.0 or earlier.)
- **Clients** (from listening mode): ready if they offer one.
- **Not scanned**: targets whose latest scan failed.

Where it can be told which machine a server runs on, the two are shown
together, so "not ready" can be followed to the old software behind it
(the same matching as in the environment CBOM, below).

**What it takes to fix.** Each machine and container image that is not ready,
or partly, says what it takes ("To fix"; the `fix` column in CSV, `fixes` in
JSON), and the report counts the machines that need only settings changed:

| To fix | Meaning |
| --- | --- |
| settings changes only | The software can do it and is set not to: a crypto policy, a service's configuration, `KexAlgorithms`, a registry setting, a VPN connection without a pre-shared key. A restart, where programs still run a replaced library, counts here too. |
| newer software | The library or program has no post-quantum key exchange, so it needs another version. |
| settings changes and newer software | Some parts need one, some the other. |
| cannot be told | For example a service that was probed and refused ML-KEM although its library has it, with no setting found to explain it. |

Each reason ends with `[needs a settings change]` or `[needs newer
software]` where that is known. Only the software that counts towards the
machine's answer is considered. A "settings changes only" machine may still
need its services restarted, and a change tried before it is relied on.
Servers and clients seen over the network have no "To fix": it cannot be told
from outside, but the machine they run on says, where that is known.

In the text and Markdown reports, servers, clients and container images
are a table each (name, service, post-quantum answer, reason, and the
machine it runs on with that machine's answer); each machine has a short
block of its own: its answers for TLS, SSH, VPN and data at rest, the servers
it runs, why it is not ready, and its certificates. In Markdown the
answers have the same symbols as the verdicts of a scan report (✅ ready,
⚠️ partly, ❌ **not ready**, ❓ **unknown**); on the web page they are
coloured.

"Ready" is about key exchange only, which protects traffic recorded today
from being decrypted later. Certificates and signatures are not
considered in the answers, and your security policy plays no part. For
information, each machine also shows its own certificates (from the host
scan) under it: the machine's certificates answer, and a line for each
certificate with its key and chain answer and the service that uses it,
running or not. These never change a machine's answer or its reasons. The
text and Markdown reports list the first five certificates; the other formats list
them all (`certificates` and `certificate_lines` in CSV and JSON).

The web page is a single file that opens in any browser without a server
or internet connection. You can search it, filter by answer or site, and
sort by clicking a column heading. In the text and Markdown reports a
machine's Go programs are cut short after three; the other formats list them all.

**These reports list your weak systems: treat them as sensitive.**

---

## Listening mode: reporting on clients

Listening mode turns the scan round. clavesight waits for clients to
connect and reports what each one offers in its first message: TLS
versions, groups, signature schemes and cipher suites, SSH algorithms
(key exchange, host keys, ciphers, MACs and compression) or IKE
algorithms. The connection is then refused, so the client sees a failed
connection. No data is exchanged and no login is ever accepted.

Point the client (a browser, an SSH client, a mail program, a VPN
client) at the machine running clavesight:

```sh
clavesight -listen :8443                       # one client on port 8443, then stop
clavesight -listen :8443 -count 0              # every client, until Ctrl-C
clavesight -listen 127.0.0.1:2222 -count 3     # three clients, on this machine only
clavesight -listen :2525 -protocol smtp        # a mail client using STARTTLS on an unusual port
sudo clavesight -listen :500                   # an IKE (IPsec VPN) client, over UDP
```

Detection of the client's protocol:

- **Clients that speak first** are detected automatically: TLS, SSH,
  LDAP, RDP, PostgreSQL, SQL Server, XMPP.
- **Clients that wait for a greeting** (SMTP, IMAP, POP3, FTP, MySQL)
  are recognised by the usual port (25 or 587, 143, 110, 21, 3306). On
  any other port, give `-protocol`.
- **IKE clients** are detected on ports 500 and 4500. Elsewhere, use
  `-protocol ike`.

Ports below 1024, such as 443, 22 and 500, need administrator (root)
rights.

Reports can be printed as text, Markdown (`-format markdown`), a web page (`-format html`),
JSON (`-format json`, with `-compact` for one line per client) or a CBOM (`-format cbom`).
With `-format html` or `-format markdown` and more than one client, the clients go into one
page or document, with an overview table first (as for a
[list of targets](#from-a-list)). It is printed after the last client
(`-count 3`), or when Ctrl-C is pressed (any `-count`), with the clients seen
so far:

```sh
clavesight -listen :8443 -count 0 -format html > clients.html   # press Ctrl-C when done
``` They can be added to the results
file, labelled with a site:

```sh
clavesight -listen :8443 -count 0 -site london -save results.jsonl
```

Clients saved this way appear in the environment CBOM alongside the
servers.

A client report is laid out like a server's, with the same two lines at
the top, worked out from what the client offers (the server then picks
from that offer):

- **Harvest now, decrypt later** is *protected* when the client offers only
  post-quantum key exchange, *partly protected* when it offers classical
  key exchange (or TLS 1.2) as well, so that a server without post-quantum
  support still gets a classical connection, and *exposed* when it offers
  none. An IKE client counts as protected only if its post-quantum
  (additional) key exchange is required in every proposal, not optional.
- **Post-quantum status** asks whether the client also accepts post-quantum
  certificates (TLS) or host keys (SSH). For IKE it says *not assessed*.

Lists are in the client's order of preference, which a note under each
heading says.

---

## Scanning this machine (`clavesight host`)

`clavesight host` reports on the machine it runs on. It makes no network
connections unless asked to with
[`-probe-services`](#connecting-to-the-services--probe-services). Run it on each machine to cover, from the USB stick or a
file share:

```sh
clavesight host                                   # text report
clavesight host -format markdown                  # Markdown, for a ticket or wiki
clavesight host -format html > machine.html       # one web page
clavesight host -format json                      # JSON
clavesight host -format cbom                      # CBOM of this machine
clavesight host -save results.jsonl -site london  # add it to the results file
clavesight host -skip-path /srv/share,/data       # leave large data folders out of the search
clavesight host -include-caches                   # search caches too (left out by default)
clavesight host -search-path /opt,/srv              # search only these folders
clavesight host -probe-services                   # also connect to the listening services
```

### Services' TLS settings

On Linux and FreeBSD the host scan reads the TLS settings of **nginx**,
**Apache**, **PostgreSQL**, **MariaDB**, **MySQL**, **Postfix**, **Dovecot**,
**HAProxy**, **Exim**, **ProFTPD**, **vsftpd** and **OpenLDAP**, if they are installed,
whether or not they are running:

| Service | Settings read |
| --- | --- |
| nginx | `ssl_protocols`, `ssl_ecdh_curve`, `ssl_ciphers`, `ssl_conf_command` |
| Apache | `SSLProtocol`, `SSLCipherSuite`, `SSLOpenSSLConfCmd` |
| PostgreSQL | `ssl_ecdh_curve` or `ssl_groups`, `ssl_min_protocol_version`, `ssl_max_protocol_version`, `ssl_ciphers` |
| MariaDB, MySQL | `tls_version`, `ssl_cipher`, `tls_ciphersuites` |
| Postfix | `tls_eecdh_auto_curves`, `tls_ffdhe_auto_groups`, `smtpd_tls_protocols`, `smtp_tls_protocols` and their `_mandatory_` forms |
| Dovecot | `ssl_curve_list`, `ssl_min_protocol`, `ssl_cipher_list` |
| HAProxy | `ssl-default-bind-curves`, `-ciphers`, `-ciphersuites`, `-options`; on `bind` lines `curves`, `ciphers`, `ciphersuites`, `ssl-min-ver`, `ssl-max-ver`, `no-tlsv13` |
| Exim | `tls_eccurve`, `openssl_options` |
| ProFTPD | `TLSECDHCurve`, `TLSProtocol`, `TLSCipherSuite` |
| vsftpd | `ssl_ciphers`, `ssl_ciphersuites`, and the version switches `ssl_sslv2` to `ssl_tlsv1_3` |
| OpenLDAP | `TLSECName`, `TLSProtocolMin`, `TLSCipherSuite`, in `slapd.conf` or as `olc…` in `cn=config` |

A setting that switches TLS 1.3 off, or leaves no ML-KEM group, counts
towards the machine's TLS answer, with the file, the line and what to change.
The TLS versions a setting switches on are classified by the policy; cipher
lists are shown but not classified.

**Adding an ML-KEM name needs OpenSSL 3.5 or later.** An older library does
not know the name, and some servers then do not start. Where a fix offers to
remove the line instead, that is the safe choice.

A setting that is not there usually leaves the TLS library's own lists, which
have ML-KEM where the library does. This table gives the exceptions, and what
is particular to each server:

| Server | What to know |
| --- | --- |
| nginx before 1.23.4 | With no `ssl_protocols` line it does not offer TLS 1.3. The Red Hat family's packages do, so this is not reported for them. |
| PostgreSQL before 18 | One classical curve by default, and it can be given no more: upgrade, then set `ssl_groups`. |
| PostgreSQL 18 | `ssl_groups` has no ML-KEM group by default: set `ssl_groups = 'X25519MLKEM768:SecP256r1MLKEM768:prime256v1'`. The old name `ssl_ecdh_curve` still works, and is read. |
| MySQL 8 | Classical curves, with no setting for them: use a release that can. |
| Postfix before 3.10 | Its own list is classical, and naming an ML-KEM group does nothing: upgrade to 3.10 or later. From 3.6.17, 3.7.13, 3.8.8 or 3.9.2, setting `tls_eecdh_auto_curves` and `tls_ffdhe_auto_groups` to nothing also works (from Postfix's manual; not tried on those releases). |
| Exim | `tls_eccurve` takes elliptic curve names only. **Do not put an ML-KEM name in it**: tried with 4.100, every TLS connection then fails. Remove the line, or set it to `auto`. |
| vsftpd | No setting for groups; only switching TLS 1.3 off counts. Red Hat's build spells that `ssl_tlsv1_3`, FreeBSD's `ssl_tlsv13` (its manual gives the first), and each does not start with the other. |

**Built with GnuTLS.** Where Exim uses GnuTLS (Debian's does), its settings
above are for OpenSSL only and are not reported; nor is `TLSECName` for such
an OpenLDAP. Their GnuTLS settings are not read.

**Which settings count.** A database that accepts connections from its own
machine only (PostgreSQL's default) is listed but does not count, as that
traffic cannot be recorded on the way. PostgreSQL's settings are listed only
where TLS is on (`ssl = on`), and its version comes from the data folder,
which only root or the database's user can read. Postfix's are listed where
it uses TLS to receive mail or to send it: its group lists serve both, and
mail it sends leaves the machine, so a Postfix that only listens on the
machine itself still counts if it sends with TLS.

**Limits.** Settings are not matched to ports or names: every `server` or
`<VirtualHost>` block counts, and one setting overridden everywhere still
counts. A directive sharing a line with `server {` is not seen, nor are
settings inside Apache's `<IfDefine>` read as conditional. Postfix's settings
for one port (`-o` in `master.cf`) are not read, nor is what HAProxy and nginx
use to connect to the servers behind them, or Exim's settings for outgoing
mail.

### Connecting to the services (`-probe-services`)

The libraries show what a machine's software can do. A service can still
switch post-quantum key exchange off in its own settings, or be a version
that cannot use it. With `-probe-services`, clavesight also connects to the
services listening on the machine, from the machine itself, and records what
each accepts. It works on Linux, FreeBSD and Windows. Run it as root or
administrator. Without that, every listening port is still listed, but
Linux does not say which program another user's port belongs to. It is shown
as "unknown program", and is connected to only if its port number is a well
known one.

The **listening services** section has a row for each service that answered:
its port, program, TLS versions, TLS 1.3 key exchange groups and whether it
is post-quantum ready. Each service also counts towards the machine's TLS
answer. One with no post-quantum key exchange says what stops it, as far as
the library it uses can tell:

| Cause | What it means |
| --- | --- |
| its settings or the service itself, not the library | The library can do ML-KEM. Look at the service's settings, or for a newer version of the service. |
| the library | The TLS library it uses cannot do ML-KEM here. |
| unknown | The library was not identified, or it has loaded several that differ. |

TLS versions and cipher suites are classified by the policy, and those that
do not comply are listed under the table. Certificates are judged in their
own section.

**What is connected to.** Only ports and programs clavesight knows to speak
TLS: web, mail, directory, database, file transfer and messaging services,
and Windows' RDP and HTTPS. Every other listening port is listed as not
checked. A MySQL or MariaDB server that does not listen on loopback (one bound
to a single network address) is also left alone, because connecting to it can
get the machine's own address blocked. SSH is left to the SSH server's
settings. Services that listen only
on `127.0.0.1` or `::1`, UDP services, and programs running in containers
(other than through a published port) are not checked.

A setting that rules ML-KEM out is named after the cause, where clavesight
reads that service's settings (next section).

**Before using it, know that:**

- A full TLS scan is made of each service, which is many short connections.
  They appear in the services' logs, and a tool that blocks repeated
  connections (fail2ban, for example) could act on them.
- One connection sees one virtual host: another name on the same port may be
  set up differently.
- A service that refuses the machine's own name, or needs a particular one,
  is listed as not checked, with what it said.

The report starts like a server report: what was scanned, then the two
summary lines. Each section then starts with one sentence saying what it
covers. Unlike a server report, each finding is shown beside what it
judges rather than in a list of findings (see below). For a machine the
summary lines are its post-quantum readiness answers (described below).
**Harvest now, decrypt later** is *protected* when every TLS and SSH
stack found can use a post-quantum key exchange (and every VPN connection
requires one), *partly protected* when some can and *exposed* when none
can, with the TLS, SSH and VPN answers in brackets. **Post-quantum status** also looks at the machine's own
certificates: *PQC safe* (protected, and every certificate post-quantum
or none found), *PQC capable* (some post-quantum, classical still in
use) or *not yet*, with the reason in brackets. The answer for encrypted
disks is the first line of the disk encryption section.

**Disk search** comes straight after the summary lines, before the
findings: the folders searched and ignored, and what could not be read,
so you know what the rest of the report covers before reading it.

**TLS and SSH software** is one table of every library and program that
makes TLS or SSH connections: what it is for (TLS or SSH), whether it can
use a post-quantum key exchange and the reason, the policy's verdict
(*compliance*), which running programs use it (or, if none, which programs
on the disk need it), and where it is. A library
found by the disk search rather than in the system's library folders has
"(bundled copy)" after its name, for example `NSS 3.125.1 (bundled copy)`
for Firefox's own NSS: it came with other software, so it is updated with
that software, not by the system's library updates. A library built into a
program's own file is named with that file, for example `BoringSSL in chrome`
or `OpenSSL 3.1.4 in code-tunnel`, with what the program was built from when
the file's name does not say it: `BoringSSL in claude-desktop (Electron
45.6.1)`. As in every report, the best
come first: those that can use post-quantum key exchange, then those not
known, then those that cannot, and within each the policy's best verdict
first. Libraries that are not counted in the answers (building blocks
such as Libgcrypt, copies not used for TLS, libraries inside Java
archives) are a section of their own near the end, just before the
notes, **Other cryptography libraries**, introduced by "Not used for TLS
or SSH, therefore not part of the "Harvest now, decrypt later"
reporting", with what each is and the policy's verdict, best first. A
file the system's package manager did not install has "(not from a
package)" after its path, explained by one line under the table: system
updates cannot update it, as it may have been installed by hand or by
other software.
Not counted is not the same as not judged: Libgcrypt, for example, is
judged by its version. The **compliance** column holds what the policy
says about each one. Every other finding is shown, with its verdict,
where it is described: an SSH host key under the SSH server's settings,
a root certificate under the trust stores, a certificate under the
machine's certificates, and so on, so the readable report does not list
them again. **Other non-compliant findings**, near the end, appears only
for a finding no section shows (the JSON report and the readiness report
made with `-from` list them all).
The column gives the policy's reason when it says more than "no
post-quantum key exchange" (for example *end of life*), and for Java and
Go programs what else they allow ("also allows: SHA-1 handshake
signatures, ..."). Go programs that make no TLS connections are not
listed, as programs in other languages that use no cryptography library
are not; the JSON report lists them all. A library inside a Java archive
is named with the part found, as one library is often several archives
("Bouncy Castle 1.80 (bcprov)", "... (bcpkix)"), with what the part is.
What each can do is read from its class files whether or not anything
uses it, as for every other library; for Bouncy Castle only `bcprov` (or
`bc-fips`) holds the algorithms, and the other parts use them. These are not counted in
the answers because a Java program does its TLS through its Java
installation, which is counted, unless it chooses otherwise.

The exception is **Bouncy Castle's TLS part** (`bctls`, or the FIPS
edition `bctls-fips`): a whole TLS stack that a Java program can use
instead of Java's own, so it is a row of this table, named "Bouncy
Castle TLS", and counts in the TLS answer. It is judged on what its
class files hold, not its version:

| Found | Answer | Rule (built-in verdict) |
|---|---|---|
| `X25519MLKEM768` first in its default list (1.87 and later) | ready | `Bouncy-Castle-TLS-with-ML-KEM` (recommended) |
| `X25519MLKEM768` in its default list after the classical groups (1.81 to 1.86) | ready | `Bouncy-Castle-TLS-ML-KEM-after-classical` (acceptable) |
| no `X25519MLKEM768` (1.80 and older), or the FIPS edition | not ready | `Bouncy-Castle-TLS-without-ML-KEM` (non-compliant) |

Versions 1.81 to 1.86 offer `X25519MLKEM768` by default but last, with
only an x25519 key share, so a client gets ML-KEM only from a server that
prefers it (OpenSSL 3.5 does, asking for it with a HelloRetryRequest).
A server following the client's order gives x25519. As a server, every
version from 1.81 follows the client's order, so a client that offers
ML-KEM first gets it. The FIPS edition names the group but, with
`bc-fips` (2.1.3, which has no ML-KEM), offers none. A program that sets
its own list (`jdk.tls.namedGroups`, or in its code) is not seen.

Like
Libgcrypt, Bouncy Castle's algorithms part is judged on whether it has
ML-KEM, read from its class files rather than its version:
`Bouncy-Castle-with-ML-KEM` (recommended) or
`Bouncy-Castle-without-ML-KEM` (non-compliant). Its other parts hold no
algorithms of their own, and the other libraries found in Java archives
have no rules yet, so their compliance column says *not assessed*.

**Post-quantum readiness** is worked out as one answer for
TLS (can this machine's TLS stacks negotiate ML-KEM?) and one for SSH
(can its SSH use a post-quantum key exchange?), each *ready* (every stack
found can), *partly* (some can), *not ready* (none can) or *none found*,
the same words as the readiness report and its CSV. The JSON report and
the readiness report's `-format json` use short fixed values for programs:
`yes`, `partly`, `no`, `unknown` and `none`. Both
are in brackets on the first summary line, and each stack, with why, is a
row of *TLS and SSH software* (the JSON report has them under
`pq_readiness`; a results file holds `readiness_facts` instead, what the
answer is worked out from). For example, on RHEL 9 OpenSSL 3.5 and
GnuTLS 3.8.10 have ML-KEM, but the DEFAULT crypto policy allows no
ML-KEM group, so both say "not ready" for that reason. The answer takes into
account:

- each library's version, and for GnuTLS whether it was built with
  ML-KEM;
- the crypto policy, for the distribution's own OpenSSL, GnuTLS, NSS,
  libssh and OpenSSH server;
- FIPS mode: Red Hat's OpenSSL then uses its FIPS provider, which has
  ML-KEM only from 3.5 (RHEL 9's is 3.0.7). GnuTLS and NSS do negotiate
  ML-KEM in FIPS mode (checked on AlmaLinux 10); Red Hat's Java does not;
- Java's version and settings, Go programs and bundled copies found by
  the disk search, and on Windows SChannel's groups;
- the OpenSSH server by its settings (see below).

**What is in use.** The scan also looks at the programs running at the
time: which of those libraries, Java installations and Go programs they
have loaded, and which of them listen for connections (TCP). The report
lists them, and:

- **Which programs need each library.** Every program and library says
  in its own file which libraries it needs, and the system's loader finds
  them in a fixed order of folders. The disk search reads those lists (it
  never runs the program, as `ldd` can) and so knows, for a library that no
  running program has loaded, which programs on the disk would load it: a
  stopped service, a nightly job, a tool. The IN USE BY column then says
  "not running; needed by curl, wget and 40 more", and the JSON report has
  the full list (`linked_by`). A library that nothing runs and no program
  needs says "not running; no program found needs it", after a search of
  the whole machine. Chains are followed (curl needs libcurl, which needs
  libssl, which needs libcrypto), and so are modules that programs load as
  they run, such as Python's `_ssl` module. Not seen: libraries a program
  opens by name while it runs (plugins, `dlopen`), programs with everything
  built in (Go and Rust, usually), and anything inside containers, snaps
  and Flatpak applications, which have their own libraries.
- **Run it as root or administrator** to see every program. Then, where
  something is in use for TLS (or SSH), finds that no running program uses
  and no program on the disk needs do not count in that answer: an old
  library left on the disk does not turn a ready machine into "partly".
  They are still listed. A library that programs on the disk need counts,
  even if none was running: they can be started at any time.
- Without those rights, or if nothing for that protocol is running, every
  find counts. What no running program was found using then reads "not
  seen" instead of "not running".
- A library updated on disk but still loaded in its old form is listed
  with the programs to **restart** (Linux only). As administrator (root),
  the old copy is read from the running program's memory map and judged by
  what it contains, such as "old OpenSSL 3.2.2 still running: no ML-KEM".
  Without those rights its abilities are not known, and it counts as
  "unknown".
- SSH server settings and .NET always count.

It is a snapshot. What is running is certainly used; what is not running
may still be, by a nightly job or a command typed now and then, which is
why a library that programs on the disk need still counts. Programs
in containers are not looked into, and files in container images always
count. Only program paths and port numbers are recorded, never command
lines. This works on Linux, Windows and FreeBSD.

**Containers.** Files the disk search finds inside **Docker** or **Podman**
images and containers, or in **Incus** containers, are labelled, for example
`[Docker image eclipse-temurin:8-jre]` (run as root; **containerd** images and containers, as used by Kubernetes, k3s
and RKE2, are named from containerd's own database files, for example
`[a layer of image docker.io/library/nginx:alpine]`; Docker's newer
"containerd image store" uses the same files and is read the same way, but
has not been tried). They count in
the machine's answer, and **each image also gets an answer of its own**, in
the host report and as "Container images" in the readiness report. It is built
from the files a container made from the image would see (a later layer's
upgrade or deletion counts), not from the image's settings or from what runs
in it. "none found" means no TLS or SSH software was recognised in it.

**Incus containers** are treated like Docker's and Podman's: their files are
searched from the host, each is labelled and gets its own line, and nothing
is run in them or written to them. Running containers, and stopped ones on
`dir` or `btrfs` pools, are seen where they are. A **stopped container on a
ZFS pool** is mounted **read-only** (nothing in it can be run) in a private
folder under `/run`, searched and unmounted; the report says which. This
needs root and happens only on a whole-machine scan (not with
`-search-path`). Stopped containers on LVM pools, and Incus virtual
machines, are not seen. Some Incus installs (the snap, for example) mount
running containers where the host cannot see them: those are listed under
problems as not searched. Run clavesight inside a virtual machine, or inside a
container you want judged as a full system (packages, settings, services).

**Repeated copies.** In the readiness summary (here and in the readiness
report), copies of one file that give the same answer are shown once, with
"and N more copies". The library list, JSON and CBOM name every one.

**Machine certificates.** The certificates a machine presents to
others (a web server's, Remote Desktop's, a client certificate). On Windows
they are read from the registry's Personal, WebHosting (IIS) and Remote
Desktop stores, for the machine and for every user whose profile is loaded.
On Linux and FreeBSD they are read from the usual certificate files:
`/etc/pki/tls/certs`, `/etc/ssl/certs`, `/usr/local/etc/ssl` and its
`certs` folder, and Let's Encrypt's `live` folders (`/etc/letsencrypt` and
`/usr/local/etc/letsencrypt`) and, on a Kubernetes node, the cluster's own
folders (below). The configuration of common services is read
too, for the certificate files it names, wherever they are: nginx,
Apache (Debian, Red Hat, SUSE and FreeBSD layouts), Postfix, Dovecot,
HAProxy, OpenVPN, PostgreSQL, MariaDB/MySQL, Exim, OpenLDAP (slapd),
Prosody (also its `certs` folder), Cockpit, coturn (Jitsi Meet's TURN server;
Jitsi's web server and XMPP server are nginx and Prosody), Mosquitto, vsftpd (when
`ssl_enable` is on), ProFTPD, Samba, Squid, and MySQL 8's own certificate in
its data folder. Each certificate found that way says which service
names it, in which configuration file, and whether that service was running
when the scan was made and on which ports it listens. On Windows, Remote
Desktop (its `SSLCertificateSHA1Hash` setting, or, when none is chosen, the
certificate in its own store) and HTTP.sys bindings (IIS, and WinRM over
HTTPS or AD FS, which use the same) are matched to the machine's
certificates by thumbprint, and run state comes from the port the service
listens on. A service that is
configured but stopped shows as "not running". A configuration file that
names a certificate or key file that does not exist is reported as a
problem. A line with a variable in it (`$host`) is skipped. CA certificates are not listed, since the trust stores cover them, and a
file with more than 20 certificates is taken for a CA bundle and skipped. A
certificate marked as a CA is still listed if its private key is kept next
to it, because many self-signed server certificates are marked so.

**Running containers (Linux).** On a whole-machine scan as root, the same is
done inside each container that is running (Docker, Podman, Incus, Kubernetes
pods and others: found as a group of processes with a file system of their own,
by their oldest process), read as the container sees it: its own `/etc`, bind mounts and secrets, and a
link that starts with `/` (`/etc/nginx/ssl/cert.pem -> /run/secrets/cert`)
meaning the container's file. A service shows as running if its program runs
in that container, and its ports are the container's network's. The
certificate says which container it is in. Stopped containers and images are
not read this way (their libraries and Java are still found by the disk
search), and a container's own trust store is not read: the chain is followed
through the host's certificates. A Docker container shows by its name and a
Kubernetes container as "Kubernetes pod namespace/name (container id)", worked
out from the pod's host name and DNS search list; other containers show by
the runtime's ID.

**Kubernetes nodes.** The folders where a node keeps the cluster's own
certificates are read like the others: `/etc/kubernetes/pki` (kubeadm, with
its `etcd` folder), `/var/lib/kubelet/pki`, k3s and RKE2's
`/var/lib/rancher/.../server/tls` and `agent`, and MicroK8s's `certs`. They
include the cluster CA (listed when its key is kept beside it, as on a
control-plane node), the API server's and etcd's certificates and the
kubelet's. A key in the same file as the certificate (the kubelet's
`kubelet-client-current.pem`) counts as found. Certificates embedded in a
kubeconfig file are not read.

For each certificate the report gives its subject, issuer, validity and
uses, the key's algorithm and size, the signature algorithm, and where the
**private key** is. On Windows that is read from the key provider's name:
none on this machine, the software key store, the TPM, a smart card, or
another provider. On Linux and FreeBSD it is whether a key file sits next to
the certificate under the usual names (`privkey.pem`, `<name>.key`,
`<name>-key.pem`, or the same names in the `private` folder). For a machine
certificate clavesight never opens the private key file: it only checks that
the file exists. (Where
one file holds both, as HAProxy's bundles and Postfix's `chain_files` do, it
is read for the certificates only; private key blocks are not decoded, kept
or shown.)

A certificate's key and its signature are judged separately, as in the
network scan, because they can differ: the key of a certificate signed by a
post-quantum CA (ML-DSA) can still be RSA. The issuers above it are found in
the machine's own intermediate and root stores (on Linux and FreeBSD, the
system trust store and the CA certificates in these same folders) and judged
too. The **certificates** answer for each certificate is "yes" if its key,
its signature and every issuer's key and signature (a root's signature on
itself does not count) are post-quantum (ML-DSA or SLH-DSA), "partly" if
some are, "no" if none are, and "unknown" if an algorithm is not
recognised. If an issuer is not found the chain is marked incomplete, and
the answer is at best "partly". An expired certificate is listed and not
judged. The machine's answer sits beside the TLS, SSH and data at rest
answers and changes none of them: certificates are classical almost
everywhere today, so "no" says where things stand, not that something is
wrong. Each certificate also names the services that use it (see above). In a
CBOM they are certificate components with the issuers found above them (a
certificate that a server sends and a machine holds is one component), and
a `clavesight:machine-certificate` property of the host says where each is,
where its private key is, which service uses it and whether it was running.

**Certificate and key files.** Beyond what the machine presents, the disk
search makes an inventory of the certificates and private keys kept in
files anywhere on the machine, users' home folders included (a file there is
marked as that user's, "user alice"; elsewhere "machine"). The report lists
them in two sections, **CERTIFICATE FILES** and **PRIVATE KEY FILES**, one
row each, with the policy's verdict. They do not change the machine's
Certificates answer, which is about what it presents.

- **Certificate files** are those named `.pem`, `.crt`, `.cer`, `.cert` or
  `.der` (PEM or DER) and the keystores `.p12`, `.pfx`, `.jks` and
  `.keystore` (PKCS #12, JKS), up to 1 MB. Each certificate shows its
  subject, key, signature, expiry and where its private key is: in the same
  file, in the keystore, or a key file next to it (`server.key` beside
  `server.crt`, `web-key.pem` beside `web-cert.pem`, `privkey.pem` beside
  `fullchain.pem`). A keystore whose certificates are encrypted with a
  password is listed as not read: passwords are not guessed. A file's
  issuers are not looked for, and an expired certificate is listed and not
  judged.
- **Left out**, and counted under the table by why: files in test and
  example folders (`test`, `tests`, `testdata`, `fixtures`, `examples`,
  `samples`, `demos` and the like), in documentation folders
  (`/usr/share/doc`), in language package folders (`node_modules`,
  `site-packages`, `dist-packages`, `vendor`, `gems`) and inside container
  images; CA lists the trust stores already read; CA bundles (more than 20
  certificates); copies of certificates in the trust stores; copies of
  CAs refused on purpose (such as FreeBSD's `/usr/share/certs/untrusted`),
  which are counted under REFUSED CAS; and the machine's own certificates and their key files, which are listed under
  MACHINE CERTIFICATES.
- **Private keys are described from their public part only.** The secret
  part of a key is never read. A key file (`.key`, `.p8`, `.pk8`, `.ppk`,
  SSH keys named `id_*`, or a `.pem` or `.der` that holds a key) is read a
  byte at a time, and reading stops before the secret: the PEM label and
  headers; for PKCS #1 RSA and DSA the size, from the public modulus that
  comes first; for PKCS #8 the algorithm (RSA, ECDSA and its curve, Ed25519,
  ML-DSA, ML-KEM, SLH-DSA...), which comes before the key; for an EC key
  in OpenSSL's own form (SEC1) the curve, from the length of the whole
  key, without reading any of it; for OpenSSH's and PuTTY's formats the
  public key, which they keep in clear. Whether a password protects the
  key is shown too; for an encrypted PKCS #8 file that is all that can be
  known. An SSH key with its `.pub` file beside it is described from the
  `.pub`, without opening the key file. A key with a certificate beside it
  is shown with the certificate; SSH servers' host keys are shown with the
  server. The operating system reads whole disk blocks, so a key file's
  bytes pass through its file cache in any case; clavesight only asks for
  the bytes it needs. A `.pem` file that holds certificates as well as a
  key (key first or last) is read through for its certificates: the key's
  lines are passed over, neither decoded nor kept.

**Windows certificate stores.** On Windows the same inventory covers the
machine's other certificate stores, in a section of its own, **WINDOWS
CERTIFICATE STORES**: every store of the machine that no other section
reads (Personal, Web Hosting and Remote Desktop are under MACHINE
CERTIFICATES; the root and untrusted stores under TRUST STORES). That takes
in Intermediate Certification Authorities, Trusted Publishers, Trusted
People, Certificate Enrollment Requests, Test Roots, Preview Build Roots and
the rest, the stores set by group policy (such as the Encrypting File
System and BitLocker recovery agents) and those published in Active
Directory (such as NTAuth, the CAs trusted for smart card logon), and each
service's own stores. Each certificate shows its store as Windows names it
and, if the machine holds its private key, which key store has it.
Certificates already listed elsewhere are counted under the table, and a
certificate Go cannot read (a few very old ones) is listed as not read.
Users' own stores are not read: most keys worth a user's protecting are on
a smart card or similar.

In JSON they are `certificate_files`, `key_files` and
`certificate_files_left_out`, and `store_certificates` and
`store_certificates_left_out`. In a CBOM each certificate is a certificate
component and each key a `private-key` component (its kind and size, and
for SSH keys the public key's fingerprint), with `clavesight:certificate-file`
and `clavesight:key-file` properties of the host saying where each is
(`clavesight:store-certificate` for a Windows store).

**Package-signing keys.** The keys the package manager trusts to sign
the packages it installs, in **PACKAGE-SIGNING KEYS**. Whoever holds one
can have software of their choosing installed, and they last for years,
so they are among the first keys a quantum computer would be turned on.
Only their publisher (the distribution or vendor) can replace them, so
the built-in policy grades them like root CAs (the `software-signing`
use): RSA of 2048 bits or more and elliptic curves are acceptable,
smaller or older keys (RSA 1024, DSA) non-compliant, post-quantum keys
recommended.

- **apt** (Debian, Ubuntu): the keyrings each repository names
  (`signed-by` in `/etc/apt/sources.list` and `sources.list.d/*.list`,
  `Signed-By:` in `.sources` files, including a key written out in the
  file), and the global keyrings (`/etc/apt/trusted.gpg`,
  `/etc/apt/trusted.gpg.d/`), which apt uses for repositories that name
  none. Other files in `/usr/share/keyrings` are not trusted unless a
  repository names them (Debian keeps its retired keys there).
- **rpm** (Red Hat family, SUSE): the keys imported into rpm's database,
  asked of rpm itself, and the key files the enabled repositories name
  (`gpgkey=file://...` in `/etc/yum.repos.d` or `/etc/zypp/repos.d`, with
  `$releasever` and the like filled in), which dnf imports when first
  needed. Keys named by web address are not fetched.
- **pkg** (FreeBSD): each enabled repository's trusted keys. FreeBSD's own
  repositories keep only a SHA-256 fingerprint of their key on the machine
  (the repository sends the key itself), so its kind cannot be told and
  the row says so. A repository with no `signature_type` is not checked at
  all, and is named under the table.

The keys are OpenPGP keys, read by clavesight itself: each key's
algorithm and size or curve, fingerprint, name, expiry and revocation,
including the post-quantum OpenPGP algorithms (ML-DSA-65+Ed25519,
ML-DSA-87+Ed448, SLH-DSA; a composite key is graded by its ML-DSA half).
A signing subkey is listed on its own row; encryption subkeys are left
out. Nothing is verified. A key found in several files is one row, with
every file and the repositories each is used for. Expired and revoked
keys are listed but not judged. A GnuPG "keybox" file, which apt does
not accept either, is listed as not read.

**Secure Boot.** On Linux and Windows, **SECURE BOOT** gives Secure Boot's
state (on, off, or setup mode, in which any program can enrol keys) and
the keys the firmware trusts: PK (the platform key, usually the maker's),
KEK (the keys that may change the lists), db (boot software must be
signed by one of these) and, on Linux, shim's Machine Owner Keys
(`MokListRT`, which include the distribution's own). The refused list
(dbx) is counted, not listed: it is mostly hashes of known-bad boot
programs. The keys are graded like package-signing keys. Firmware has no
trusted clock and does not check end dates, so a certificate past its
end date still works and is still graded, marked "(passed)". Microsoft's
2011 certificates passed their end dates in 2026; the report notes when
they are trusted without their 2023 replacements, as boot software
Microsoft signs from now on will not then start. On Linux the variables
are read from `/sys/firmware/efi/efivars` (most can be read without
root); on Windows reading them needs administrator rights. A machine that
starts with BIOS has no Secure Boot, which the report says. On FreeBSD
the report says whether the machine starts with BIOS or UEFI, but does
not read the keys yet.

**Kernel module signing (Linux).** **KERNEL MODULE SIGNING** says
whether the kernel requires the modules (drivers) it loads to be signed,
and the keys it trusts for that. A key that signs modules can put code
into the running kernel. Signatures are "required" when the kernel was
built to require them (`CONFIG_MODULE_SIG_FORCE`), when started with
`module.sig_enforce=1`, or under lockdown (which Secure Boot usually turns
on); "checked, not required" when an unsigned module still loads (it
marks the kernel "tainted"); or "not checked". The hash the modules are
signed with (`CONFIG_MODULE_SIG_HASH`, from the kernel's build settings
in `/boot`) is graded by the policy. As root, the keys in the kernel's
keyrings are listed: built into the kernel (`.builtin_trusted_keys`),
added later (`.secondary_trusted_keys`), the Machine Owner Keys shim
passes on (`.machine`), the firmware's (`.platform`) and those for file
signatures (`.ima`); refused entries (`.blacklist`) are counted. The
kernel names each key and its kind, but not the size of an RSA key, which
it will not show even to root; such a key is graded as RSA alone, like
package-signing keys. Without root the settings are shown and the report
says the keys need root.

In JSON they are `software_signing_keys` (with `unsigned_repositories`),
`secure_boot` and `kernel_keys`. In a CBOM each OpenPGP key and kernel
key is a `public-key` component and each Secure Boot certificate a
certificate component, with `clavesight:software-signing-key`,
`clavesight:secure-boot`, `clavesight:secure-boot-key`,
`clavesight:kernel-module-signing` and `clavesight:kernel-key` properties
of the host saying where each is.

**TPM.** On Linux, Windows and FreeBSD the report names the security chip: version,
maker, vendor string (the nearest thing to a model) and firmware. It is for
information and changes no answer; it is also in the readiness report
(`tpm` in CSV and JSON). On Linux, a TPM 2.0's maker and firmware need root.
FreeBSD needs root, and its `tpm` driver loaded (`kldload tpm`; it is not
loaded by default). Without it the report says that a TPM is attached but
could not be asked, if the machine's firmware lists one (as shown by
FreeBSD's `devinfo`).
clavesight only reads these properties; it does not list or use keys.

**Disk encryption** (LUKS on Linux, BitLocker on Windows). The report lists each encrypted
volume, its cipher and how it can be unlocked, and gives a separate
**data at rest** answer: "no" if a volume can be opened using public-key
cryptography, which someone holding a copy of the disk could one day
break. Each public-key unlock method has the policy's verdict beside it.
The report also says how many encrypted disks were found, and how many
disks could not be read (run as root to read them all).

| Unlocked by | Public-key cryptography? |
| --- | --- |
| passphrase, key file or recovery key | no |
| FIDO2 token | no |
| TPM 2.0 | no |
| TPM 1.2 (BitLocker) | **yes**: it seals the key with RSA-2048 |
| TPM 1.2 with a PIN or startup key, or TPM version unreadable | unknown |
| network unlock (Clevis and a Tang server) | **yes** |
| smart card (PKCS #11) | **yes** |
| BitLocker certificate: smart card or data recovery agent | **yes** |
| BitLocker Network Unlock | **yes** |
| BitLocker Active Directory account or group | unknown |

For a BitLocker certificate the report also gives the certificate's
thumbprint and the key's algorithm and size (for example RSA-3072), where
Windows says them.

A TPM 1.2's private key stays in the chip, and its public half is not
stored on the disk, so the risk is lower than for network unlock; it still
relies on RSA.

One such method is enough to expose a volume, even if it also has a
passphrase. A BitLocker volume with protection switched off (suspended)
is "no" too: its key is on the disk for anyone to read. If network unlock is combined with something else so that
both are needed, it does not count. **Run as root or administrator**:
without it Linux lists only open volumes, as "unknown", and Windows says it
could not check. For BitLocker, clavesight runs Windows' own PowerShell to
ask for each volume's cipher and kinds of unlock; where PowerShell is
restricted the answer is "unknown". Only the cipher and the kinds of
unlock are recorded: no keys, passwords, salts or server addresses. It does
not change the TLS or SSH answers.

**The .NET Framework** (Windows) uses SChannel, but its programs built
for 4.6.2 or older choose the TLS version themselves and never use TLS
1.3, where ML-KEM is, unless the registry value
`SystemDefaultTlsVersions` is 1. The report shows that value and
`SchUseStrongCrypto` for 64-bit and 32-bit programs. A value of 0, or an
installed .NET Framework 3.5, counts as "no" in the readiness answer. A
value not set gets a note only. The disk search (Windows) also reads each
.NET Framework program outside the Windows folder, without running it: the
version it was built for, and its `.config` file's
`Switch.System.Net.DontEnableSystemDefaultTlsVersions` setting. A program built
for 4.6.2 or older, on a machine where `SystemDefaultTlsVersions` is not 1
for both 64-bit and 32-bit programs, or one whose `.config` turns the
system's versions off, is listed as staying below TLS 1.3 (readiness "no").
Programs that can use TLS 1.3 are not listed. A program can still fix its
TLS version in its own code (`ServicePointManager.SecurityProtocol`), which
is not looked at. Programs of .NET (formerly .NET Core), also self-contained
ones, use SChannel on Windows and the system's OpenSSL on Linux and bring no
TLS of their own, so they follow the machine's settings.

**WinHTTP** (Windows) is the library that many installers, updaters,
services and PowerShell scripts use for HTTPS. Normally Windows chooses its
TLS versions, but the registry value `DefaultSecureProtocols` can limit
them. If it is set (for 64-bit or 32-bit programs) and TLS 1.3 is not in
the list, those programs never use ML-KEM: the report says so, in the notes
and as "no" in the readiness answer. Not set, or a list with TLS 1.3, says
nothing.

**GnuTLS, NSS and libssh** use their own lists from the crypto policy
(`gnutls.config`, `nss.config`, `libssh.config`) when it has them, not
OpenSSL's: on AlmaLinux 10 FIPS libssh allows `mlkem768x25519-sha256` and
the OpenSSH server does not. The lists, and the OpenSSH client's, are shown
and classified with the rest of the policy.

**The OpenSSH server** is judged by `KexAlgorithms` in `sshd_config`
(also `/usr/local/etc/ssh/` on FreeBSD and `%ProgramData%\ssh` on
Windows), read as sshd reads it: included files, the first value winning,
`+`, `-` and `^` changes to the default list, and on RHEL 8 the crypto
policy given on sshd's command line. When the default list matters, it is
post-quantum from OpenSSH 9.0. The report shows the setting and the file it
is in, and classifies the algorithms it names. RHEL lets only root read
`sshd_config`; otherwise the answer falls back to the crypto policy or the
package's version, and says "sshd_config not read". Options given to sshd
when it is started (such as `SSHD_OPTS`) are not read. The version is read
from the `sshd` program itself (without running it), so FreeBSD's base
system server and Windows' OpenSSH are covered too. Microsoft's build is
different: it has post-quantum key exchange only from 10.0, so the 9.5 in
Windows Server 2025 has none. The OpenSSH server and client are also
classified on that answer, so one whose settings name nothing still gets
a verdict: the policy rules `SSH-server-post-quantum` and
`SSH-client-post-quantum` (recommended) when they use a post-quantum key
exchange, `SSH-server-no-post-quantum` and `SSH-client-no-post-quantum`
(non-compliant) when they do not. When the answer is not known they are
not classified.

The report also lists the server's **host keys**: the keys named by `HostKey`
lines, or sshd's default files, read from their public halves (`.pub`), so
no special rights are needed. Each shows its type, size and fingerprint, and
is classified by the policy. `HostKeyAlgorithms` is read the same way as
`KexAlgorithms`; a key that none of the setting's algorithms can use (a FIPS
system's sshd leaves out Ed25519) is marked "not offered". That covers a
plain list with wildcards and a list that takes names out of the default
(`-ssh-rsa*,rsa-sha2-*`), checked against `sshd -T`. A `HostCertificate` line
names an OpenSSH certificate for a host key: it is shown with the key inside,
its names, its dates (and "expired") and the certificate authority's key that
signed it, which is classified as a root key, since clients that trust it
accept the host on that key's strength. `TrustedUserCAKeys` names a file of
authority keys whose user certificates sshd accepts: they are listed too,
with their fingerprints, and classified as root keys, since whoever holds
one can sign a certificate that lets someone in. Host keys, certificates
and authority keys do not change the readiness answer, which comes from key exchange: no OpenSSH
release has post-quantum host keys yet.

**Keys that can log in.** The `authorized_keys` files that sshd reads are
read for every user: the files `AuthorizedKeysFile` names (with `%h`, `%u`
and `%%`; by default `.ssh/authorized_keys` and `.ssh/authorized_keys2` in
each home folder, root's included). On Windows, the administrators' shared
file `administrators_authorized_keys` is read as well. One line counts
every key by kind (for example "8 keys for 3 users: 3 ECDSA P-384, 2 RSA
1024 bits, 1 Ed25519, 1 DSA"). After that, only the *poor* keys are listed,
by user: keys the policy rejects for a reason other than being
quantum-vulnerable, such as RSA of 1024 bits or DSA. Each is shown with its
file and line numbers. Every SSH key in use today is quantum-vulnerable and
OpenSSH has no post-quantum key type for logging in yet, so Ed25519 and RSA
of 2048 bits or more are only counted. A key line with the `cert-authority`
option trusts an authority to sign user certificates; such lines are
always listed and classified as root keys. The comment at the end of a key
line (often an e-mail address) is not kept. An `AuthorizedKeysCommand` is
named but never run. Other users' files can only be read as root; without
it, the report says how many users' files could not be read. When
`sshd_config` itself cannot be read, sshd's default files are assumed and
the report says so. In JSON this is `authorized_keys` under the SSH server.
Its `user_keys` list holds every key that can log in, by user, file and
kind, with its line numbers, so that the results can be judged again with
another policy: a saved report or results file therefore names every user
who has a key, not only those with poor ones. The poor ones are those with
a verdict under the part `poor_authorized_key` in the report's
[`verdicts`](#the-json-report-facts-and-verdicts) (the item is the kind of
key, such as "RSA 1024 bits"). Versions up to 0.4.0 wrote only the poor
keys, as `poor`; results they saved are still read. In the CBOM it is the server's properties `clavesight:ssh-authorized-keys`,
`clavesight:ssh-poor-authorized-keys` and
`clavesight:ssh-authorized-authority`.

`Ciphers` and `MACs` are read the same way as `KexAlgorithms` (included
files, the first value winning, `+`, `-` and `^` changes, and the crypto
policy on RHEL 8). The report shows each setting and the file it is in, or
"not set: sshd's default list applies", and lists the ciphers and MACs it
names, which are classified by the policy. A list that only takes names out
of the default (`-3des-cbc`) does not name what is left, so nothing is
listed for it. They do not change the readiness answer: post-quantum
readiness is about key exchange and keys. In a CBOM each server is a
protocol component pointing at the algorithms its `sshd_config` allows
(key exchange, ciphers and MACs) and its host keys.

**The OpenSSH client** (the `ssh` program on Linux and the BSDs, and
Microsoft's `ssh.exe` in `System32\OpenSSH` and Git for Windows' `ssh.exe` on
Windows) is judged
the same way from `ssh_config`, with the client's own rules: only settings
that apply to every connection give the machine's answer (outside any block,
under `Host *`, or under `Match all` / `Match final all`, which is how RHEL
brings in the crypto policy; a `Match` whose conditions are all true for every
connection, such as `Match host *`, counts too, but `Match exec` never does:
the command is not run). `KexAlgorithms` in a block for particular
hosts (`Host *.example.com`) apply to some connections only: they are listed
separately as "Only for some hosts" with whether each names a post-quantum
key exchange, and the readiness line says how many there are, but they do
not change the answer. The client's `Ciphers` and `MACs` are read like the
server's, from the settings that apply to every connection only. Users' own `~/.ssh/config` files are deliberately not
read: they are not the administrator's to control and can change at any
time, and an `Include ~/...` line is listed as not read. The client's default
list is the
server's (post-quantum from OpenSSH 9.0; from 10.0 for Microsoft's build),
and on Windows the file is `%ProgramData%\ssh\ssh_config`. Git for Windows' is read from
`Program Files\Git\etc\ssh\ssh_config` (installed for all users). Other
copies of `ssh.exe`, such as one installed for a single user, are judged by
their version alone.

The machine's known hosts file (`/etc/ssh/ssh_known_hosts`, or
`%ProgramData%\ssh\ssh_known_hosts`) is read for its `@cert-authority`
lines: the authorities whose host certificates the client accepts, for the
hosts each line names. They are listed and classified as root keys like the
server's user authorities; plain host keys and `@revoked` lines are left out.
Users' own `known_hosts` files are not read.

**VPN settings** (Linux and FreeBSD) give the machine a **VPN** answer of
its own, beside TLS and SSH. A network scan sees a VPN only where it
listens; a gateway or laptop that only connects out shows nothing to it,
yet its traffic can be recorded just the same. Only files are read: no
program is run, and private keys are never read, only whether a setting
is there. The VPN SETTINGS section lists each connection or tunnel, the
file it is in and its answer:

- **strongSwan** (`swanctl.conf` and its `conf.d` folder in
  `/etc/swanctl`, `/etc/strongswan/swanctl` or `/usr/local/etc/swanctl`,
  and the older `ipsec.conf`) and **Libreswan** (`ipsec.conf` and what it
  includes, such as `/etc/ipsec.d/*.conf` and, on Red Hat systems, the
  crypto policy's settings). A connection is *ready* only if every IKE
  proposal it allows **requires** ML-KEM, for example strongSwan's
  `ecp256-ke1_mlkem768` or Libreswan's `;addke1=ml_kem_768`. ML-KEM that is
  only optional (`ke1_none`, `+none`, or alongside a classical choice) is
  *not ready*, as a peer without it is still accepted. The same applies to a connection
  with no proposals of its own: neither program's default proposals
  include ML-KEM (checked with strongSwan 6.0.6 and Libreswan 5.4.2), and
  neither does Red Hat's crypto policy for Libreswan. Also *not ready*:
  IKEv1; a connection that accepts IKEv1 as well as IKEv2; strongSwan's
  `ipsec.conf` with an `ike=` list that does not end with `!` (strongSwan
  then adds its default proposals); and Libreswan in FIPS mode, which
  refuses ML-KEM and does not load the connection (strongSwan in FIPS mode
  accepts it). For Libreswan the installed version counts too: ML-KEM came
  in 5.4, and 5.4 and 5.4.1 let a peer skip an additional key exchange
  (CVE-2026-115846, fixed in 5.4.2). The key exchanges a connection names
  are classified by the policy, like a network scan's. The ESP (traffic)
  proposals are listed but do not change the answer: the traffic's keys
  come from the IKE exchange.
- **WireGuard** (wg-quick's `/etc/wireguard/*.conf` or
  `/usr/local/etc/wireguard`, systemd-networkd's `.netdev` files and
  NetworkManager's connections). WireGuard always uses X25519, which a
  quantum computer could break, so a tunnel is *ready* only if every peer
  has a **pre-shared key**, which is mixed into the keys. This holds only
  if the pre-shared key was itself shared safely, which the files cannot
  show. A key that NetworkManager keeps outside the file (with an agent)
  gives *unknown*. A key added after start-up (`wg set`, a `PostUp`
  command) is not seen. This matters for tools that make WireGuard
  post-quantum by agreeing a fresh pre-shared key while the tunnel runs,
  such as Rosenpass or Mullvad's quantum-resistant tunnels: the key is
  never written to a file, so such a tunnel is reported *not ready* even
  though it is protected. Check those tunnels by hand.

These files are usually readable by root only. Without root, a folder or
file that cannot be read makes the VPN answer *unknown*, and says so.
NetworkManager keeps every connection root-only, network cards included,
so those are only mentioned in a note and do not change the answer.
Windows is not looked at yet (its WireGuard keeps its settings encrypted).

It is worked out from facts only, so a policy file does not change it.
Libgcrypt, Nettle and liboqs are building blocks, not TLS stacks, and
are not counted.

**What it reports:**

- the machine's name and machine ID;
- the operating system, version and processor type;
- the machine's own IP addresses (not loopback or link-local ones);
- whether it ran with administrator (root) rights;
- **cryptographic libraries** (Linux, FreeBSD and Windows so far):
  OpenSSL (every version installed, with its OpenSSL providers such as
  the FIPS provider and their versions; the FIPS provider's can be older
  than OpenSSL's own), LibreSSL, GnuTLS, NSS, Libgcrypt, Nettle, libssh and
  liboqs, found in the system's library folders (including those listed
  in `/etc/ld.so.conf`; on Windows `System32`, `SysWOW64` and the folders
  on the `PATH`, which finds the LibreSSL Windows Server 2025 ships as
  `System32\libcrypto.dll`). A `libcrypto.dll` with no `libssl.dll` beside
  it, as OpenSSH for Windows ships, cannot make TLS connections: it is listed
  under other cryptography libraries and does not count towards the TLS
  answer. For each library: its version, file, and what it can do
  (TLS 1.3, ML-KEM and so on). Versions are read from the files
  themselves (NSS's `libnss3.so` has a "Version: NSS 3.110" text, which
  also gives the version of the copy inside Firefox's package; Firefox's
  `nss3.dll` on Windows holds its version as a lone string; either is
  trusted only if the file's ML-KEM text agrees with it, otherwise the
  version is "not known". Nettle has none, so its package's version is
  used, if the package is named after the library);
  no program found is ever run. The built-in policy judges
  OpenSSL, GnuTLS, NSS, Libgcrypt and libssh by version (Mbed TLS and
  Botan by whether their file holds ML-KEM or ML-DSA; wolfSSL by whether it was built
  with ML-KEM, a build option), chiefly on
  whether they have ML-KEM; GnuTLS 3.8.8 or later also needs to have
  been built with ML-KEM (Red Hat's is, Debian 13's is not), which
  clavesight reads from the library file;
- **the package** each library and Java came from, asked of the system's
  package manager, with its exact version: `rpm` on the Red Hat family
  (RHEL, Rocky, Alma, Oracle Linux, CentOS Stream, Fedora), for example
  `openssl-libs 1:3.5.9-1.el9_9`, `dpkg` on Debian and Ubuntu, for
  example `libssl3t64 3.5.10-1~deb13u1`, `apk` on Alpine, for example
  `libcrypto3 3.5.10-r0`, and `pkg` on FreeBSD for software from the
  ports collection. FreeBSD's own OpenSSL and OpenSSH are part of its
  base system, which is not made of packages, and a note says so. A library or Java that belongs to no
  package was installed by hand and is not updated with the system; its
  path in the report says "(not from a package)". Other cryptography software installed as packages
  (crypto-policies, krb5-libs, the `openssl` command-line tool, VPN
  software and so on) is listed too, in the JSON report and the CBOM
  only: nothing in that list is judged on its own, as what it uses is
  judged in *TLS and SSH software* (on Windows the report lists the
  installed programs with their own cryptography). Old library packages
  kept for older programs, such as Debian's `libssl1.1`, show up with
  their own versions;
- **FIPS mode** (on, off or unknown). Inside a container this is the
  host machine's setting. On Windows it is the "System cryptography: Use
  FIPS compliant algorithms" switch;
- the **system-wide crypto policy** (`update-crypto-policies`, for
  example `DEFAULT` or `DEFAULT:PQ`): which TLS versions, groups and
  signature schemes OpenSSL is allowed, and which key exchanges and host
  key algorithms the SSH server is allowed. Each is classified by the
  security policy exactly as the network scan classifies a server, so a
  policy that still allows SHA-1 appears under non-compliant findings;
- each OpenSSL's **openssl.cnf**: whether it follows the crypto policy,
  which providers it switches on, and any TLS settings of its own. In
  FIPS mode, Red Hat's OpenSSL also loads the `fips` and `base`
  providers by itself, whatever the file says; they are then shown as
  "loaded automatically". Any other OpenSSL 3 (one built by hand, or
  brought by other software) ignores FIPS mode, and a note says so
  unless its `openssl.cnf` switches the `fips` provider on;
- **VPN settings** (Linux and FreeBSD): each strongSwan and Libreswan
  connection, with its IKE proposals and whether they require ML-KEM, and
  each WireGuard tunnel, with whether every peer has a pre-shared key (see
  "VPN settings" above);
- the **trust stores** (Linux, FreeBSD, Windows and Java): the lists of
  root certificate authorities (CAs) the machine trusts. These are the system's own store
  (`/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` on the Red Hat
  family, `/etc/ssl/certs/ca-certificates.crt` on Debian, Ubuntu and
  Alpine, `/var/lib/ca-certificates/ca-bundle.pem` on SUSE,
  `/etc/ssl/cert.pem` and the `ca_root_nss` package's list on FreeBSD)
  and each OpenSSL's default CA file and folder (`cert.pem` and `certs/`
  in its OPENSSLDIR). On Windows they are the machine's registry stores:
  `ROOT` (Windows' own roots and any added), `AuthRoot` (Microsoft's root
  program: Windows fetches each root the first time it is needed, so it
  holds only those used so far), and the roots set by group policy or
  Active Directory; a root in `ROOT` that is not in Microsoft's root
  program list is marked "added locally". A root whose RSA key is marked
  for RSA-PSS signatures only (some roots made since 2025) is shown as
  an RSA key of its size like any other; a key of a type clavesight does
  not know is shown as "unknown key type" with its number (OID). For Windows roots the report
  also gives the uses Windows trusts each for (for example only code
  signing) and Microsoft's limits on it (for example "not trusted for
  server authentication in certificates issued after 2021-02-01"). Each
  user's own stores are not read. The disk search also finds the **CA
  bundles that programs carry**, files named `cacert.pem`, `ca-bundle.crt`,
  `ca-bundle.pem`, `ca-certificates.crt`, `tls-ca-bundle.pem`, `cabundle.pem`,
  `cert.pem`, `roots.pem` (gRPC's) or `curl-ca-bundle.crt` with at least three
  certificates, such as Python's `certifi`. The list **built into each Node.js
  program** is read out of the program file too (it is compiled in as text,
  and is what `tls.rootCertificates` returns); Node.js uses it instead of the
  system's list unless started with `--use-system-ca` or `--use-openssl-ca`,
  and `NODE_EXTRA_CA_CERTS` adds to it. More lists are read the same way:
  the list built into **Chromium and the programs made from it** (Chrome,
  Edge, Electron applications such as VS Code: about 110 roots and some
  intermediate CAs; used for HTTPS by default, in some versions together with the
  system's list); the fallback list built into a **Go program** that imports
  `golang.org/x/crypto/x509roots/fallback` (Go uses it only when the machine
  has no roots of its own), and the certificates in **RubyGems'**
  `rubygems/ssl_certs` folders (its own servers' roots, trusted by `gem` and
  `bundler` besides the system's list). Each is its own store ("application CA bundle"), unless it is
  exactly the system's list, which then shows it as another name; a note
  says when a bundle trusts roots the system's list does not (a company's
  own root added to `certifi`, for example). Bundles inside containers are
  not read. Each **Java** installation's own list
  is read too (`lib/security/cacerts`, or `jssecacerts`, which Java uses
  instead when it exists), in either of Java's formats: JKS, or PKCS #12
  without a password as Java 18 and later ship it; a keystore whose
  certificates are protected by a password is reported as not read (no
  password is guessed). Red Hat's Java uses the system's list, and shows
  as the same store; Temurin and other builds ship their own, and
  Debian's Java installations share `/etc/ssl/certs/java/cacerts`. Each
  Java's entry names the list it uses ("Trusted CAs"). A list found under several names is shown once,
  with the other names under "Same list at". Only roots are counted:
  expired certificates, and ones that are not self-signed, are left out
  and counted. Each root's **key** is classified with the policy's
  `certificate-authority-root` rules (see [Rules for one use](#rules-for-one-use)),
  so a policy can refuse P-256 roots, as in the example above; a
  root's signature on itself never is. Post-quantum ML-DSA keys are
  recognised (`ML-DSA-44`, `-65`, `-87`), here and in server
  certificates, and so are SLH-DSA keys and signatures, which Go itself
  cannot read (named from their OIDs). The text report has one table of the stores (how many
  roots each holds; for a Java list or CA bundle, how many of those the
  system store does not trust, *not in system store*: programs using it
  trust a different list, and an old copy can still trust roots the
  system has since dropped, and will not receive post-quantum roots when
  the system does; which libraries use it by default, the
  symbolic links to it, and identical copies of it elsewhere; a numbered
  note says what a kind of store is), then lists only the
  **non-compliant root certificates**, those whose keys are weak even
  without a quantum computer (such as RSA 1024 bits; every root is
  classical today, as there are no post-quantum roots yet, so sound
  classical roots are acceptable), and the **locally added root
  certificates** (private CAs, from
  `/etc/pki/ca-trust/source/anchors`, `/usr/local/share/ca-certificates`,
  `/etc/pki/trust/anchors` or, on FreeBSD, `/usr/local/share/certs`; or,
  on Windows, set by group policy or Active Directory), each root once with
  the stores it is in and, when there are some, the Java lists it is
  *not in*. Java trusts only its own store (`cacerts`): a Java from the
  distribution uses one rebuilt from the system's root certificates
  (Debian's `/etc/ssl/certs/java/cacerts`), so it has the root, but a Java
  installed by hand or bundled with a program has its own copy, which
  nothing updates. Java programs using those do not trust the root,
  unless it is imported with `keytool`;
  the JSON report lists every root. A note says when a CA was added
  locally but `update-ca-trust` / `update-ca-certificates` / `certctl
  rehash` has not been run since, so it is not trusted yet, and when an
  OpenSSL has no default CAs at all. **Disabled root certificates** (Red Hat's
  blocklist, Debian's `!` lines in `/etc/ca-certificates.conf`,
  FreeBSD's untrusted folders, Windows' `Disallowed` stores and
  Microsoft's list of distrusted certificates) are counted. In the CBOM,
  every trusted root is a certificate component that the machine depends
  on, so when a certificate authority is distrusted the CBOM shows which
  machines still trust it. A root added locally, from Group Policy,
  trusted only for some uses or not a CA certificate also has a
  `clavesight:trusted-root` property of the machine naming its store, and
  each store is summarised in a `clavesight:trust-store` property. This
  makes a host CBOM a few hundred KB larger; in an environment CBOM each
  root is listed once, however many machines trust it;
- **Java** (every system): each installation found through `JAVA_HOME`,
  the usual Java folders (`/usr/lib/jvm`, `/opt`, `/usr/java`,
  `/Library/Java/JavaVirtualMachines`, `C:\Program Files` and so on) and,
  on Windows, the registry. For each: its version and vendor, the
  package it came from, what it can do (TLS 1.3; ML-KEM and ML-DSA as
  programming interfaces from Java 24; ML-KEM in TLS, the hybrid group
  X25519MLKEM768, offered by default from Java 27), its security providers, and whether it **follows the
  system's crypto policy** (`update-crypto-policies`; Red Hat's Java
  does, unless switched off; the column is shown only on a machine that
  has one). Like every other TLS stack, each Java has its
  **post-quantum** answer and the security policy's **verdict**, in the
  Java table as in *TLS and SSH software*, with the Java's trust store. In FIPS mode, Red
  Hat's Java does all its cryptography in the NSS FIPS module through
  its SunPKCS11 provider, which gives it no EdDSA, X25519, ML-KEM or
  ML-DSA (NSS's own TLS does have ML-KEM in FIPS mode; Java just cannot
  reach it), so these are left out of what it can do, with a note, and even Java 27 and later are rated
  non-compliant there. If `jdk.tls.disabledAlgorithms` refuses
  X25519MLKEM768, Java 27 offers no ML-KEM in TLS, which is reported the
  same way. Vendors are bringing the hybrid group back to older versions
  (Oracle lists 17.0.22, 21.0.14 and 25.0.5), so clavesight does not go
  by the version alone: it looks for `X25519MLKEM768` in the Java's own
  TLS code (`lib/modules`, or Java 8's `jsse.jar`), with the classic
  group's name as a check that the code was readable. Without it, the
  answer is "no", whatever the version. With it in a Java older than 27,
  the answer is *unknown*, "backported; whether it is on by default is not
  known", and the policy rule `Java-TLS-ML-KEM-backported` makes it
  non-compliant until that is checked (with `jdk.tls.namedGroups`). When
  the code cannot be read (a `jlink` image compressed), the version
  decides. A program can also choose its own groups with
  `-Djdk.tls.namedGroups=…`, but that is set when the program starts, not
  in a file, so clavesight cannot see it. That is the program's choice,
  not the machine's, so the report says nothing about it. Java is never run:
  everything is read from its files, including every settings file
  `java.security` brings in, so the settings shown are those in force.

  Java only lists what it *refuses* (`jdk.tls.disabledAlgorithms`,
  `jdk.certpath.disabledAlgorithms`), so clavesight checks those lists
  for twelve known weaknesses (SSL 3.0, TLS 1.0 and 1.1, RSA key
  exchange, SHA-1 signatures, small RSA, Diffie-Hellman and EC keys, and
  others) and reports each as *disabled*, *partly disabled* or
  *allowed*, in the JSON report. Whatever is not fully disabled is
  classified by the security policy, and those the policy refuses are
  named in the compliance column ("also allows: SHA-1 handshake
  signatures, ..."). Settings a program changes when it starts
  (`-Djava.security.properties=…`, `-Dredhat.crypto-policies=false`)
  cannot be seen from the files.
- on Windows, **SChannel**, Windows' own TLS, which every program using
  the system's TLS gets (IIS, Remote Desktop, SQL Server, Exchange,
  LDAPS, .NET, PowerShell, curl.exe and many more). Read from the
  registry:
  - which TLS versions (SSL 2.0 to TLS 1.3, and DTLS) are on, for
    programs acting as a server and as a client. A version with no
    setting has Windows' default for that Windows build, and the report
    says so ("Windows default (build 26100)"). Windows Server 2025 and
    Windows 11 24H2 and 26H2 still have TLS 1.0 and 1.1 on by default;
    the Windows Server 2028 preview (build 29706) has them off, and
    clavesight assumes that for any build from 29706 up;
  - the cipher suites, groups and signature schemes, in Windows' order,
    from group policy if it sets them, otherwise from Windows' own list.
    They are named as the network scan names them, with Windows' name
    alongside (`x25519 [curve25519]`). The older `SCHANNEL\Ciphers` and
    `KeyExchangeAlgorithms` switches (as set by IIS Crypto and hardening
    guides) are applied: a suite they switch off shows as disabled. Of the
    `Hashes` switches, `MD5`, `SHA`, `SHA256` and `SHA384` switch off
    the suites whose names end in that hash (`_SHA` is HMAC-SHA-1), as
    tested on Windows Server 2025; they do not change the signature
    schemes. `SHA512` is shown but not applied. In FIPS mode curve25519 shows as disabled, because Windows
    then leaves it out. NULL and PSK suites are marked "only if an
    application asks for it", as Windows uses them only then;
  - the smallest Diffie-Hellman and RSA keys accepted, assessed only when
    suites using them are on.

  Each is classified exactly as a network scan of a server would be. A
  program can still ask for less than SChannel allows, so a network scan
  of a Windows service (Remote Desktop on port 3389, IIS on 443) remains
  the proof of what it offers; on Windows Server 2025 the two agree;
- on Windows, **Windows' cryptography**: the versions of its
  cryptography files (CNG's `bcrypt.dll`, `bcryptprimitives.dll` and
  `cng.sys`, `ncrypt.dll`, SChannel's `schannel.dll` and
  `ncryptsslp.dll`, CryptoAPI's `rsaenh.dll` and `dssenh.dll`, and
  `crypt32.dll`), which follow Windows' own updates, and the public-key
  algorithms CNG offers, asked from CNG itself. This shows whether this
  Windows has **ML-KEM and ML-DSA** (recent Windows Server 2025 and
  Windows 11 24H2 updates do), even though SChannel uses them only once
  its groups list names them;
- on Windows, the **installed programs that bring cryptography of their
  own** (OpenSSL, Java, Python, Node.js, Git, PuTTY, OpenVPN, browsers and
  the like), from the registry's list of installed programs, with version
  and publisher. That includes programs installed for one user only (such
  as Visual Studio Code's or Chrome's per-user installs) for every user
  whose profile is loaded, meaning logged on or with a program running; a
  user who is not logged on is not looked at. Windows has no package
  manager, so libraries have no package there.

The built-in policy classifies OpenSSL by version: 1.1 and older are
non-compliant (1.1 is no longer supported upstream, although Red Hat
still fixes it in RHEL 8), 3.0 to 3.4 non-compliant too (no built-in ML-KEM or
ML-DSA), 3.5 and later recommended. Java is classified the same way:
7 and older non-compliant (no TLS 1.3), 8 to 26 non-compliant (no ML-KEM in
TLS; 24 to 26 have ML-KEM and ML-DSA only as programming interfaces), 27 and
later recommended, each corrected by what its TLS code holds (see above). Anything without post-quantum key exchange is
non-compliant, never acceptable. A Go program that uses TLS is recommended if it
offers ML-KEM by default and non-compliant if it offers nothing
post-quantum; one offering the pre-standard Kyber draft (Go 1.23) is
non-compliant, as Kyber draft is in a network scan. GnuTLS, NSS,
Libgcrypt and libssh are classified by version too (see above), and
Bouncy Castle's `bcprov` on having ML-KEM and `bctls` on what its TLS
offers by default (see above); Nettle and liboqs are listed
but not assessed. A policy file can change this (the `host` section of
`algorithms`, or the `OpenSSL-…` and `Java-…` primitives).

**The disk search** is part of every host scan. It walks every local disk
for what software brings with it, outside the system's own folders:

- **bundled libraries**: wolfSSL and Mbed TLS linked into a program (found
  by their cipher suite names, without a version; wolfSSL's ML-KEM by its
  group names), BoringSSL in programs other than Chromium (found by its source
  paths, for example Python's grpcio), OpenSSL, LibreSSL and GnuTLS copies inside
  applications, under any name the system uses (`libcrypto.so.3`,
  `libcrypto-3-x64.dll`, `libeay32.dll`, `libcrypto.3.dylib`), and OpenSSL
  provider modules in any `ossl-modules` folder, including the altered
  names Python packages use (`psycopg2_binary.libs/libcrypto-fb8d5b21.so.3`);
- **OpenSSL built into a program**, where no library file shows it:
  Node.js (also the copies shipped inside other software, such as the
  VS Code server) and Python's `cryptography` package as installed by
  pip. An old Node.js has no ML-KEM, whatever the system's OpenSSL has,
  so it counts in the post-quantum readiness answer. The `cryptography`
  package's copy is listed and classified but not counted there, because
  Python's own TLS uses the system's OpenSSL;
- **OpenSSL compiled into any other program**, recognised by OpenSSL's own
  build and version text (a build without it is missed; WinSCP is handled
  by name). A program with only OpenSSL's cryptography, not TLS, is listed
  but not counted in the readiness answer;
- **SSH clients with their own cryptography**: PuTTY and its tools,
  TortoisePlink, WinSCP, KiTTY, FileZilla (its `libfzssh` library, or `fzsftp` in older versions), MobaXterm, and on Windows the OpenSSH `ssh.exe` (Windows'
  own, and the one in Git for Windows), with whether they have a
  post-quantum key exchange. For OpenSSH this comes from the version, not
  the program's text: Windows' own 9.5 mentions a post-quantum key
  exchange yet never offers it, and Microsoft's builds have one only from
  10.0. An old one makes the SSH answer "partly" or "no", like an old
  server. KiTTY's main program is usually packed, which hides what is
  inside it, so only its unpacked tools and builds are reported;
- **TLS compiled into programs**: **rustls** (Rust programs), with its
  version and whether its provider has ML-KEM (aws-lc-rs does, ring does
  not; with both, "unknown"); and **BoringSSL** in Chromium, Chrome, Edge
  and Electron applications (VS Code keeps Chromium's resource files in a
  folder one level below `Code.exe`, which is allowed for). This reads every program and library of 1 MB
  or more, which makes the scan slower (on one Windows server, from 19 to
  33 seconds, more the first time). Rust programs built without source
  paths are not found. Another copy of clavesight (one downloaded for another
  machine, say) is never said to have these built in, although it holds
  the texts they are recognised by: it uses Go's own TLS and is listed as
  a Go program;
- **Java installations** bundled inside applications;
- **cryptography libraries inside Java archives** (JAR, WAR and EAR
  files, including archives inside archives, such as a web application's
  `WEB-INF/lib`): Bouncy Castle, Conscrypt, Netty tcnative, Amazon
  Corretto Crypto Provider and Tink, with their version and, from their
  class files, whether they have ML-KEM, ML-DSA or SLH-DSA (for Bouncy
  Castle's TLS part, also whether its TLS offers `X25519MLKEM768`, and
  where in its default list). A copy renamed
  inside another program ("shaded") is found when its original package
  path is kept;
- **certificate and private key files**, for the inventory described
  under *Certificate and key files* above;
- **Go programs**, which carry their own TLS rather than the system's.
  For each: the Go version, whether it uses TLS at all, Go's FIPS module
  if built in, and the TLS defaults recorded in the program. A program
  built with a new Go can still keep old defaults: Docker built with Go
  1.24 has post-quantum key exchange switched off, and TLS 1.0 for
  servers, RSA key exchange, 3DES and RSA keys under 1024 bits switched
  back on. Each such default is checked and classified. A program can
  still change these when it runs; the report gives its defaults.

**Leaving folders out.** The search can take minutes on a large machine.
`-skip-path` names folders not to search, such as a file server's storage
area or a database's data, separated by commas:
`-skip-path /srv/share,/var/lib/mysql`, or on Windows
`-skip-path "D:\Shares,E:\Data"`. Each is a whole folder with everything
in it (no wildcards). The report lists what was left out, and notes a
folder that does not exist on that machine, so a mistyped one is noticed.
Anything in a folder left out is not seen, so the readiness answer does not
cover it, and programs there are not counted among those that need a
library. `-search-path` does the opposite: only the folders named are
searched. Using both, the search covers the `-search-path` folders less
anything `-skip-path` names: skipping always wins, also for a folder
holding a search folder. Neither changes the checks of the system's own folders.

**Caches are left out.** Folders a program keeps copies in to save time
are not installed software, and on a developer's machine they can hold
hundreds of old programs: `.cache` folders (Linux and the BSDs, with Go's
build cache), Go's module cache (`go/pkg/mod`, which keeps every Go
toolchain downloaded), `Library/Caches` on macOS, and on Windows each
user's `AppData\Local\Temp`, `go-build`, `pip\cache` and `npm-cache`. The
report lists each one left out. `-include-caches` searches them too. Home
folders themselves are searched: services and tools are run from them as
well.

The search also leaves out `/proc`, `/sys`, `/dev`, in-memory and network file
systems (NFS, SMB and others, on Linux recognised from the mount table;
on macOS `/Volumes` is left out), running containers' views of their
images (overlay mounts: the images' layers are searched where they are
stored, under `/var/lib/docker`, `/var/lib/containers` or
`/var/lib/containerd`, so nothing is reported twice; findings are named by
the layer's folder, not yet by the image), and on Windows network and removable
drives, the `WinSxS` store and `Windows.old`. On 64-bit Windows use the 64-bit
`clavesight.exe` for the disk search: Windows shows the 32-bit one
`SysWOW64` in place of `System32`, and the report says so. Symbolic links are not followed. It reads
only files whose names or type matter, never runs anything, and reports
what it covered: folders and files, time taken, what was left out and
anything it could not read. As a guide, a Windows Server system disk
(107,000 files) took 15 seconds, and `/usr` and `/opt` of a Linux
desktop (219,000 files) 9 seconds.

A Windows machine that was upgraded in place keeps the old system in
`C:\Windows.old` for about ten days. Nothing in it runs, so the search
leaves it out and the report lists it with the other folders left out. (On
one Windows 11 test machine it held about 150,000 files, and searching it
made the scan take 108 to 209 seconds instead of 30 to 38, and added two old
libraries that nothing uses.) To search it anyway, for example before a
rollback, name it: `-search-path C:\Windows.old`.

Packages are read with `rpm`, `dpkg-query`, `apk` or FreeBSD's `pkg`, and
on Windows from the registry; on other systems the versions come from the
library files alone, and a note says so. macOS libraries and packages are
not read yet.

**Run it as administrator (root).** Without those rights some files
cannot be read, and the report says so.

Its options are `-format` (`text`, `json`, `markdown`, `html` or `cbom`),
`-compact`, `-policy`, `-save`, `-site` and `-machine`, with the same
meaning as for the network scan,
plus `-search-path` and `-skip-path` (comma-separated folders) and
`-include-caches`.
`clavesight host -h` lists them.

A saved host goes into the environment CBOM (`clavesight -from
results.jsonl -format cbom`) as a component of type `operating-system`, next
to the servers and clients. Each machine is kept once, by its machine
ID (and site), so scanning it again replaces the older result. Its
libraries are components of type `library` (with the package's `purl`,
so the same package on several machines is one component), and the
crypto policy appears as TLS and SSH protocol components that point at
the same algorithm components a network scan uses, so what a machine
allows can be compared with what its servers offer. Each Java
installation is a `framework` component of its machine, with its
settings and checks as properties. Go programs are
`application` components and libraries inside Java archives `library`
components (with a Maven purl when known). On Windows, SChannel's TLS
versions are protocol components of the machine, like the crypto
policy's, listing its usable cipher suites and pointing at the shared
algorithm components; Windows' cryptography files are `library`
components (CNG's algorithm list is a property of
`bcryptprimitives.dll`), and installed programs with their own
cryptography `application` components.

Services' TLS appears in two ways. Each service whose
[settings](#services-tls-settings) were read is an `application` component of
its machine, such as `nginx`, with a `clavesight:tls-setting` property for
each setting: its value as written, or what the service does when it is not
set, and the file and line. With
[`-probe-services`](#connecting-to-the-services--probe-services), what each
service accepted is added as TLS protocol components with their algorithms and
certificates, as for a network scan, named by program and port
(`TLS 1.3 (nginx on port 443)`). A port that was not checked is a
`clavesight:listening-port-not-checked` property of the machine, with the
reason, so that its absence is not mistaken for there being nothing there.

The post-quantum readiness answers are not in the CBOM, which holds facts
only: they are in the text, JSON and HTML reports, and in the readiness
report made with `-from`. A library that programs need
has `clavesight:linked-by` with how many and the first ten; the JSON report
has them all. Each IPsec connection is an
`ike` protocol component pointing at the key exchanges it names (the same
components a network scan of IKE gives), with its proposals as written in
properties; each WireGuard tunnel is a protocol component pointing at
X25519, with how many of its peers have a preshared key. CycloneDX has no
field for these, so other tools show them as plain name/value pairs, or
ignore them. For tools that read CBOMs, each library, Java and Go
program that implements a post-quantum key exchange also has the
standard CycloneDX `provides` link to that algorithm (X25519MLKEM768, or
for libssh mlkem768x25519-sha256 and sntrup761x25519-sha512), whose
`nistQuantumSecurityLevel` such a tool can read. `provides` says what a
library can do; whether FIPS mode or the crypto policy stops it is in the
machine's properties (`clavesight:fips-mode`, `clavesight:crypto-policy`)
and in the crypto policy's protocol components.

---

## All options

These are the options of the network scan (`clavesight net`, or just
`clavesight`). `clavesight host` has its own short list; see
[Scanning this machine](#scanning-this-machine-clavesight-host).

| Option | Meaning |
| --- | --- |
| `-protocol name` | The protocol to scan (default `auto`). See [Protocols](#protocols). |
| `-sni name` | TLS only: the server name to send, and the domain for XMPP (default: the host given, unless it is an IP address). |
| `-timeout 5s` | How long to wait for each connection and reply. In a list of targets, `timeout=30s` on a line gives that server its own. |
| `-format name` | How to print the report: `text` (the default), `json`, `cbom` (a CycloneDX 1.7 CBOM), `markdown` or `html` (one web page), for a scan report, a client report (`-listen`), a host report (`clavesight host`) or, with `-from`, the readiness report, which can also be `csv` (for a spreadsheet). With `markdown` or `html`, several targets or clients make one document or page, with an overview first. |
| `-compact` | With `-format json` or `-format cbom`: one line instead of indented. |
| `-policy file` | Classify with this policy file instead of the built-in one. |
| `-write-policy` | Print the built-in policy and stop. |
| `-version` | Print the version and stop (it must be the only argument). |
| `-check-policy file` | With `-policy`: list the rules of the policy file that decided nothing for the results in this file (written with `-save`). |
| `-redirect-check` | TLS only: make the web request that finds HTTPS redirects: `auto` (the default: only on usual web ports such as 443 and 8443), `on` (every port) or `off` (never). In a list of targets, `redirect-check=on` on a line gives that server its own. |
| `-follow-redirects` | TLS only: also scan where the server redirects HTTPS visitors, within the same domain (up to 3 redirects). Also lets the QUIC service an `Alt-Svc` header places on another server in the same domain be scanned. |
| `-quic-check` | TLS only: if the web request finds that the server advertises HTTP/3, scan its QUIC service too: `on` (the default) or `off`. In a list of targets, `quic-check=off` on a line leaves it out for that server. See [HTTP/3](#http3). |
| `-targets file` | Scan every target in this list. `-` reads standard input. For nmap's output, convert it first with `clavesight nmap-to-list`. |
| `-parallel 4` | With `-targets`: how many servers to scan at once. |
| `-save file` | Add each report to the end of this results file. |
| `-from file` | Instead of scanning, report on a results file: the post-quantum readiness report, or with `-format cbom` one CBOM of everything. |
| `-target name` | With `-from`: the full report of this one server, client or machine, in any `-format` but csv, instead of the readiness report. |
| `-openvpn-key file` | OpenVPN only: the server's `tls-auth` or `tls-crypt` key file, without which such a server does not answer. In a list of targets, `openvpn-key=file` on a line gives that server its own. |
| `-site name` | With `-save`: the network being scanned (or that listening-mode clients are in). With `-from`: report on this site only. |
| `-machine name` | With `-save`: save this name as the machine, instead of the detected one. |
| `-listen address` | Listening mode: wait for clients on this address, for example `:8443`. |
| `-count 1` | With `-listen`: how many clients to report on (`0` = until Ctrl-C). |

`clavesight -h` prints the same list.

A flag that would do nothing is treated as a mistake, not ignored:
`-compact` without `-format json` or `-format cbom`, `-count` without `-listen`, and
`-parallel` without `-targets` stop with exit code 2. `-save` (and
`host -save`) also stops with exit code 2, before any scanning, if the
results file cannot be written.

**Exit codes:**

| Code | Meaning |
| --- | --- |
| `0` | Everything was scanned. |
| `1` | At least one target could not be scanned, or a report could not be printed or saved. |
| `2` | A mistake in the command line, the policy file or the targets file. |

The exit code says whether the scan *ran*, not whether the server
passed; read the report's non-compliant findings for that.

---

## Things to know before scanning

- **Get permission.** A scan makes 50 to 80 connections to each server,
  many of them deliberately incomplete. That can appear in the server's
  logs, or trigger an intrusion detection system. Scan only servers you
  are allowed to scan.
- **Some servers block busy clients.** MySQL and MariaDB block a client
  after 100 unfinished connections by default. clavesight keeps under
  that, and stops early (saying so in the report) if a server reports
  that it has blocked it. Mail servers may also limit connections;
  clavesight waits and retries when told the server is busy.
- **SSH servers may refuse a repeat scan.** OpenSSH 9.8 and later notices
  an address that connects often without logging in, as a scan does, and
  for a while drops or refuses its connections (`Not allowed at this
  time`). The report says when this happens. Host keys may be missing from
  it; the algorithm lists are complete if the report has them. Wait a few
  minutes before scanning again. The server's administrator will see the
  refusals in its log, and can exempt the scanning machine with
  `PerSourcePenaltyExemptList`.
- **TLS 1.3 signature schemes are inferred.** In TLS 1.3 the server's
  signature is encrypted. clavesight therefore works out which schemes
  are accepted from whether the server agrees to continue, and the
  report notes that the signature was not verified directly.
- **Certificates are checked against the operating system's trusted
  certificate authorities.** Results can differ between machines with
  different trust stores, and so can the root certificate added to the
  chain. If the scanning machine does not trust the chain, no root is
  added, and a CA key found only in the root is not classified (a host
  scan of a machine that trusts it fills the gap in the environment
  CBOM, but does not classify the server's chain again).
- **A silent UDP port proves nothing.** An IKE server that ignores
  strangers looks the same as a closed port. The report says "no IKEv2
  answer" rather than guessing which it is.
