# Clavesight user guide

Clavesight reports the cryptography of servers, clients and machines, to find
what will not be ready for post-quantum cryptography (encryption that a quantum
computer cannot break). Welcome. This page helps you get Clavesight running, and
points you to the rest of the guide.

## Contents

- [The guides](#the-guides)
- [Getting the program](#getting-the-program)
- [Before you scan](#before-you-scan)
- [A missing result is not a "no"](#a-missing-result-is-not-a-no)
- [All options](#all-options)
- [Next](#next)

## The guides

New here? Start with [Getting started](GETTING-STARTED.md).

| To | Read |
| --- | --- |
| scan servers, one or many | [Scanning servers](SERVERS.md) |
| check what your clients offer | [Listening mode](LISTENING.md) |
| scan the machine you are on | [Scanning this machine](HOST.md), which lists its own five pages |
| get reports, and keep results | [Reports and results](REPORTS.md) |
| search and check results from a script | [JSON reports in scripts](SCRIPTS.md) |
| make an inventory (CBOM, a Cryptography Bill of Materials) | [The CBOM](CBOM.md) |
| change what counts as acceptable | [Security policies](POLICIES.md) |
| see what is supported and tried | [Supported protocols](PROTOCOLS.md), [What has been tested](TESTED.md) |
| build on the results file | [The results file's records](SCHEMA.md) |
| understand how it works | [How Clavesight works](INTERNALS.md), which lists its own three pages |

## Getting the program

Clavesight is one program file, with no database and nothing to install. You
can run it from a USB stick or a file share.

### Download it

Get the file for your system from the
[latest release](https://github.com/clavesight/clavesight/releases/latest):

| File | System |
| --- | --- |
| `clavesight-linux-amd64`, `clavesight-linux-arm64` | Linux |
| `clavesight-windows-amd64.exe` | Windows |
| `clavesight-darwin-arm64`, `clavesight-darwin-amd64` | macOS (Apple silicon, Intel): built, but not yet run on a Mac |
| `clavesight-freebsd-amd64` | FreeBSD |

`SHA256SUMS` on the same page lists each file's checksum. Check your download:

| System | Command |
| --- | --- |
| Linux | `sha256sum -c --ignore-missing SHA256SUMS` |
| macOS | `shasum -a 256 clavesight-darwin-arm64`, and compare with its line |

### Check where it came from

The checksum shows that your download is complete. It cannot show that nobody
changed the files on the release page, as they could change `SHA256SUMS` too.

From v0.7.0, GitHub also keeps a signed record of each file, saying that
Clavesight's own build made it from Clavesight's source. To check a file, you
need [GitHub's `gh` tool](https://cli.github.com/), signed in to a GitHub
account (`gh auth login`):

```sh
gh attestation verify clavesight-linux-amd64 --repo clavesight/clavesight
```

It tells you that verification succeeded. If it fails for a file from v0.7.0 or
later, do not run that file.

### Make it runnable

On Linux, macOS and FreeBSD, give the file a short name and make it runnable:

```sh
mv clavesight-linux-amd64 clavesight      # use the name of your file
chmod +x clavesight
```

### Windows and macOS warnings

The programs carry no Microsoft or Apple signature, so these systems warn you.
Check your download first, then:

- **Windows:** at "Windows protected your PC", choose **More info**, then
  **Run anyway**.
- **macOS:** allow it under **System Settings**, **Privacy & Security**, or run
  `xattr -d com.apple.quarantine clavesight-darwin-arm64`.

### Or build it

With [Go](https://go.dev/dl/) installed, in the project folder:

```sh
CGO_ENABLED=0 go build -o clavesight ./cmd/clavesight
```

In PowerShell, set `$env:CGO_ENABLED=0` first, then
`go build -o clavesight.exe ./cmd/clavesight`. To build for another system, add
`GOOS` and `GOARCH`:

```sh
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o clavesight.exe ./cmd/clavesight
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -o clavesight-mac ./cmd/clavesight
```

`CGO_ENABLED=0` stops a Linux build depending on the C library of the machine
that built it, so it runs on any distribution. Such a build does not find names
known only through LDAP/SSSD or mDNS (`.local`): scan those by IP address, with
`-sni NAME`.

### Running it

`clavesight -version` says which release you have; your own build says `dev`.
The examples say `clavesight`: on Windows type `clavesight.exe`, and on Linux or
macOS `./clavesight` from the current folder.

Windows PowerShell 5.1 saves `> file.json` as UTF-16, which some tools refuse.
Use `cmd.exe`, PowerShell 7, or `| Out-File -Encoding utf8 file.json`. The
results file is always UTF-8.

## Before you scan

Two things are worth knowing first, so that a scan causes no surprises.

- **Get permission.** A scan makes 50 to 80 connections to each server, many of
  them deliberately incomplete. They can appear in logs or set off an intrusion
  detection system. Scan only servers you are allowed to scan.
- **Some servers block busy clients**, MySQL and MariaDB among them. See
  [Busy and cautious servers](SERVERS.md#busy-and-cautious-servers).

## A missing result is not a "no"

Clavesight finds out what a server does by trying things. Most servers answer plainly, and you can trust what they say. Some do not, and a result can then be missing.

| Cause | What to do |
| --- | --- |
| The server wants a particular name (the report says "unrecognized name") | add `-sni NAME` |
| It is very slow (Clavesight waits up to 30 seconds for a slow reply) | add `-timeout 30s` |
| It wants a login first, as some VPN servers do on UDP | scan its TCP port |
| It refuses clients that keep connecting (MySQL, OpenSSH, strongSwan, VNC) | wait a few minutes, and scan less often |
| It serves one client at a time, as `openssl s_server` does | check it another way |
| The network loses packets (UDP scans) | scan again |
| A UDP port is silent | it may be closed, or ignoring strangers: the report cannot say which |

If a server stops answering the offers that decide the post-quantum answer,
Clavesight asks once more. Still nothing, and the answer is "unknown", not
"no".

Before you rely on something being absent:

- read the report's **problems** list;
- check it with another client, such as `openssl s_client`, especially for a
  missing post-quantum group;
- scan again after a few minutes.

Two more limits: TLS 1.3 signature schemes are inferred, as the signature is
encrypted, and certificates are checked against **this** machine's trusted
authorities, so another machine may see a different result. A server of a kind
[not yet tried](TESTED.md) may behave in a new way; reports of such servers are
welcome.

## All options

These are the options of the network scan (`clavesight net`, or just
`clavesight`). `clavesight host` has [its own list](HOST.md#reference).
`clavesight -h` prints this list too. Options may go before or after the host
and port: `clavesight example.com 443 -report html` works.

### What to scan

| Option | What it does |
| --- | --- |
| `-protocol NAME` | the [protocol](SERVERS.md#protocols) (default `auto`) |
| `-sni NAME` | TLS: the server name to send, and the domain for XMPP |
| `-timeout TIME` | how long to wait for each reply (default `5s`) |
| `-targets FILE` | scan every target in a list; `-` reads standard input |
| `-parallel N` | with `-targets`: how many at once (default 4) |
| `-listen ADDRESS:PORT` | [listening mode](LISTENING.md): wait for clients |
| `-count N` | with `-listen`: how many clients (default 1; `0` for no limit) |
| `-openvpn-key FILE` | an OpenVPN server's `tls-auth` or `tls-crypt` key |

### Web redirects and HTTP/3

| Option | What it does |
| --- | --- |
| `-redirect-check MODE` | make the [redirect request](SERVERS.md#https-redirects): `auto` (default), `on` or `off` |
| `-follow-redirects` | also scan where the server redirects, within its domain |
| `-quic-check MODE` | scan an advertised [HTTP/3](SERVERS.md#http3) service: `on` (default) or `off` |

### Results and reports

| Option | What it does |
| --- | --- |
| `-save FILE` | the results file (default `clavesight.jsonl`); `none` saves nothing; `-` writes JSON Lines to standard output, and cannot be used with `-report` |
| `-report FORMAT` | print the full report: `text`, `markdown`, `html`, `json`, `cbom`; with `-from` also `csv`. At the screen, `html` and `markdown` are [saved to a file](REPORTS.md#choosing-the-output) |
| `-compact` | with `json` or `cbom`: one line |
| `-from FILE` | scan nothing; report on a results file |
| `-target NAME` | with `-from`: the full report of one server, client or machine |
| `-site NAME` | the network scanned; with `-from`, report on that site only |
| `-machine NAME` | the name to save for this machine |

### Policy and version

| Option | What it does |
| --- | --- |
| `-policy FILE` | judge with your own [policy](POLICIES.md) |
| `-write-policy` | print the built-in policy |
| `-check-policy FILE` | with `-policy`: list its rules that decided nothing for this results file |
| `-version` | print the version (must be the only option) |

An option that would do nothing is a mistake: `-compact` without `json` or
`cbom`, `-count` without `-listen`, or `-parallel` without `-targets`. A results
file that cannot be written is also a mistake. `-format`, the old name of
`-report`, says so.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | everything was scanned |
| `1` | a target could not be scanned, or a report could not be printed or saved |
| `2` | a mistake in the command line, policy file or targets file |

The exit code says whether the scan **ran**, not whether the server passed.

## Next

- [Getting started](GETTING-STARTED.md): your first scans.
- [Scanning servers](SERVERS.md): lists, protocols and nmap.
- [Reports and results](REPORTS.md): formats and the readiness report.
