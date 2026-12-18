# Clavesight

Clavesight connects to a server and reports every asymmetric (public-key)
cryptographic algorithm it supports: protocol versions, key exchange
groups (including post-quantum ML-KEM), signature schemes, cipher suites,
certificates and host keys. Each finding is classified as **recommended**,
**acceptable** or **non-compliant** against a security policy, which you
can change without rebuilding the program.

It can also work the other way round (**listening mode**). In this mode
it waits for clients to connect and reports what they offer.

A second kind of scan, `clavesight host`, reports on the machine
Clavesight runs on: its cryptographic libraries, system settings (Red
Hat's crypto policy, Windows' SChannel), Java and the
cryptography software brings with it. See
[Scanning this machine](HOST.md).

Reports come as readable text, Markdown, a web page (HTML), JSON, or a
CycloneDX 1.7 **CBOM** (Cryptography Bill of Materials). Results from many servers, many runs
and many machines can be kept in one history file and turned into a
single CBOM for the whole environment.

Clavesight is a single program file with no database and nothing to
install, so it can be carried on a USB stick or run from a file share.

[PROTOCOLS.md](PROTOCOLS.md) lists which protocols and products have been
tested, and known limits. [INTERNALS.md](INTERNALS.md) explains what
is scanned, how and why.

---

## Contents

| Guide | What is in it |
| --- | --- |
| [Getting started](GETTING-STARTED.md) | the first scans, and how to read them |
| [Scanning servers](SERVERS.md) | one server or many, protocols, HTTPS redirects, HTTP/3, nmap lists |
| [Scanning this machine](HOST.md) | `clavesight host`: how to run it and read the answer |
| [TLS libraries, Java and Windows](HOST-SOFTWARE.md) | how the software on a machine is judged |
| [SSH](HOST-SSH.md) | the SSH server, client and keys |
| [Services](HOST-SERVICES.md) | services' settings and `-probe-services` |
| [Certificates and keys](HOST-CERTIFICATES.md) | certificates, trusted authorities, signing keys |
| [VPN and disks](HOST-VPN-DISK.md) | VPNs, disk encryption, the TPM |
| [The CBOM](CBOM.md) | what a CBOM from Clavesight holds |
| [Listening mode](LISTENING.md) | reporting on the clients that connect |
| [Reports and results](REPORTS.md) | output formats, JSON, CBOM, the results file, the readiness report |
| [The results file's records](SCHEMA.md) | what a record holds and promises, for anyone building a collector or database around Clavesight |
| [Security policies](POLICIES.md) | what is judged recommended, acceptable or non-compliant |

This page has [how to get the program](#getting-the-program),
[all the options](#all-options) of a network scan and
[things to know before scanning](#things-to-know-before-scanning).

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

**Windows and macOS warn about the download**, because the programs are not
signed. Check the file against `SHA256SUMS` (above), then:

- on Windows, if "Windows protected your PC" appears, choose **More info** and
  then **Run anyway**;
- on macOS, if the system says it cannot check the program, allow it under
  **System Settings**, **Privacy & Security**, or remove the download mark
  with `xattr -d com.apple.quarantine clavesight-darwin-arm64`.

**Build it yourself.** Clavesight is written in Go. To build it you need Go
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
are not found; scan those by IP address, with `-sni NAME` for the name.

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
the UTF-8 Clavesight writes, and some tools that read CBOMs and JSON
refuse UTF-16. Use `cmd.exe`, PowerShell 7, or
`clavesight … | Out-File -Encoding utf8 file.json` instead. The results
file (`-save`) is written by Clavesight itself and is always UTF-8.

---

## All options

These are the options of the network scan (`clavesight net`, or just
`clavesight`). `clavesight host` has its own short list; see
[Scanning this machine](HOST.md).

| Option | Meaning |
| --- | --- |
| `-protocol name` | The protocol to scan (default `auto`). See [Protocols](SERVERS.md#protocols). |
| `-sni name` | TLS only: the server name to send, and the domain for XMPP (default: the host given, unless it is an IP address). |
| `-timeout 5s` | How long to wait for each connection and reply. In a list of targets, `timeout=30s` on a line gives that server its own. |
| `-report name` | Print the full report instead of the summary: `text`, `json`, `cbom` (a CycloneDX 1.7 CBOM), `markdown` or `html` (one web page), for a scan report, a client report (`-listen`), a host report (`clavesight host`) or, with `-from`, the readiness report, which can also be `csv` (for a spreadsheet). With `markdown` or `html`, several targets or clients make one document or page, with an overview first. |
| `-compact` | With `-report json` or `-report cbom`: one line instead of indented. |
| `-policy file` | Classify with this policy file instead of the built-in one. |
| `-write-policy` | Print the built-in policy and stop. |
| `-version` | Print the version and stop (it must be the only argument). |
| `-check-policy file` | With `-policy`: list the rules of the policy file that decided nothing for the results in this file (a results file). |
| `-redirect-check` | TLS only: make the web request that finds HTTPS redirects: `auto` (the default: only on usual web ports such as 443 and 8443), `on` (every port) or `off` (never). In a list of targets, `redirect-check=on` on a line gives that server its own. |
| `-follow-redirects` | TLS only: also scan where the server redirects HTTPS visitors, within the same domain (up to 3 redirects). Also lets the QUIC service an `Alt-Svc` header places on another server in the same domain be scanned. |
| `-quic-check` | TLS only: if the web request finds that the server advertises HTTP/3, scan its QUIC service too: `on` (the default) or `off`. In a list of targets, `quic-check=off` on a line leaves it out for that server. See [HTTP/3](SERVERS.md#http3). |
| `-targets file` | Scan every target in this list. `-` reads standard input. For nmap's output, convert it first with `clavesight nmap-to-list`. |
| `-parallel 4` | With `-targets`: how many servers to scan at once. |
| `-save file` | The results file every scan is added to (default `clavesight.jsonl` in the current folder). `none` saves nothing; `-` writes the results to standard output as JSON Lines, which cannot be combined with `-report`. |
| `-from file` | Instead of scanning, report on a results file: the post-quantum readiness report (as text unless `-report` says otherwise), or with `-report cbom` one CBOM of everything. |
| `-target name` | With `-from`: the full report of every server, client or machine of this name, in any `-report` but csv, instead of the readiness report. |
| `-openvpn-key file` | OpenVPN only: the server's `tls-auth` or `tls-crypt` key file, without which such a server does not answer. In a list of targets, `openvpn-key=file` on a line gives that server its own. |
| `-site name` | With a scan: the network being scanned (or that listening-mode clients are in). With `-from`: report on this site only. |
| `-machine name` | Save this name as the machine, instead of the detected one. |
| `-listen address` | Listening mode: wait for clients on this address, for example `:8443`. |
| `-count 1` | With `-listen`: how many clients to report on (`0` = until Ctrl-C). |

`clavesight -h` prints the same list.

A flag that would do nothing is treated as a mistake, not ignored:
`-compact` without `-report json` or `-report cbom`, `-count` without `-listen`, and
`-parallel` without `-targets` stop with exit code 2, and so does a results
file that cannot be written, before any scanning (name another with
`-save`, or use `-save none`). The old name of `-report`, `-format`, stops
with a message that says so.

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

### A scan can be incomplete, and a missing result is not a "no"

Clavesight finds out what a server does by connecting and trying things, so
what it reports depends on how the server answers. Most servers answer
straightforwardly. Some do not, and then a result can be missing, or the
scan can fail, even though the server is perfectly ordinary. This has
happened often enough in testing that you should know how to read it.

These are the known causes:

- **The server wants to be asked in a particular way.** Some servers answer
  only when given the right server name (SNI) or ALPN protocol, or only
  when the first message is the one they expect. When every handshake is
  refused with an "unrecognized name" alert, the report says so: give the
  name with `-sni NAME`. A server that is slow to answer is waited for, up to
  30 seconds a reply, and the report says it was slow; a mail server that
  greets late is found out and scanned as mail, though such a scan can
  take a minute. A server slower than that needs a longer wait, such as `-timeout 30s`.
- **The server wants a login first.** Some VPN servers ignore every client
  that has not already logged in over another connection, so their UDP
  port shows no answer.
- **The server refuses clients that keep connecting.** A scan is many short
  connections, and several products take that for an attack: MySQL and
  MariaDB, OpenSSH, strongSwan and VNC servers have all blocked or ignored
  Clavesight after a few scans. The report says so where it can tell, but
  results from a scan that ran into this may be partial. Wait a few
  minutes, or scan less often.
- **The server serves one client at a time.** Some test and example
  servers (`openssl s_server` is one) cannot cope with a scan's many
  connections.
- **The network loses packets.** UDP scans (IKE, DTLS, QUIC, OpenVPN) cope
  with some loss by repeating questions, but a lossy path can still leave
  gaps.

When a server that has been answering suddenly goes quiet on the offers that
decide the post-quantum answer (TLS 1.3, or a key exchange group), Clavesight
asks again once. If that gets no answer either, the report lists "no answer
to some post-quantum offers" and the answer is "unknown", not "no". A server
that refuses with an alert, or hangs up, is still taken to have said no, as
that is how a server says it.

What to do about it:

- **Read the `problems` list** in the report. It says where a scan had
  trouble, and the results beside it may be incomplete.
- **Treat "not seen" as different from "not there".** If a feature,
  version or group is missing from a result and the scan listed problems,
  or the server is of a kind listed above, check with another client (for
  example `openssl s_client`) before relying on its absence. A missing
  post-quantum group is the case that matters most.
- **Scan again before trusting a surprising result,** after a few minutes'
  wait, and with `-sni NAME` or `-protocol NAME` if you know what the server is.

Clavesight has been tried against the products listed in
[PROTOCOLS.md](PROTOCOLS.md); a server of a kind not listed there may behave
in a way it has not met. Reports of such servers are welcome.

- **Get permission.** A scan makes 50 to 80 connections to each server,
  many of them deliberately incomplete. That can appear in the server's
  logs, or trigger an intrusion detection system. Scan only servers you
  are allowed to scan.
- **Some servers block busy clients.** MySQL and MariaDB block a client
  after 100 unfinished connections by default. Clavesight keeps under
  that, and stops early (saying so in the report) if a server reports
  that it has blocked it. Mail servers may also limit connections;
  Clavesight waits and retries when told the server is busy.
- **SSH servers may refuse a repeat scan.** OpenSSH 9.8 and later notices
  an address that connects often without logging in, as a scan does, and
  for a while drops or refuses its connections (`Not allowed at this
  time`). The report says when this happens. Host keys may be missing from
  it; the algorithm lists are complete if the report has them. Wait a few
  minutes before scanning again. The server's administrator will see the
  refusals in its log, and can exempt the scanning machine with
  `PerSourcePenaltyExemptList`.
- **TLS 1.3 signature schemes are inferred.** In TLS 1.3 the server's
  signature is encrypted. Clavesight therefore works out which schemes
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
