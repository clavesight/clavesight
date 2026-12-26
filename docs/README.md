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
| read a report as a web page or Markdown | [Web pages and Markdown reports](WEB-REPORTS.md) |
| search and check results from a script | [JSON reports in scripts](SCRIPTS.md) |
| make an inventory (CBOM, a Cryptography Bill of Materials) | [The CBOM](CBOM.md) |
| judge by a stricter policy, or your own | [Security policies](POLICIES.md) |
| see what is supported and tried | [Supported protocols](PROTOCOLS.md), [What has been tested](TESTED.md) |
| build on the results file | [The results file and the JSON report](SCHEMA.md) |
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
| `clavesight-darwin-arm64`, `clavesight-darwin-amd64` | macOS (Apple silicon, Intel). The Intel one is tested on macOS 26. The automated tests pass on Apple silicon, but no real scan has been tried there |
| `clavesight-freebsd-amd64` | FreeBSD |

The page also has `clavesight-licences.txt`: the licences of Clavesight and of
the libraries built into it. The program prints the same with
`clavesight licences`. Keep it with any copy you pass on.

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
`--sni NAME`.

### Running it

`clavesight version` says which release you have; your own build says `dev`.
The examples say `clavesight`: on Windows type `clavesight.exe`, and on Linux or
macOS `./clavesight` from the current folder.

Windows PowerShell 5.1, the one that comes with Windows, saves `> file.json` as
UTF-16, and may garble letters and symbols that are not plain English.
Clavesight reads such a file, but some other tools refuse it. To avoid both, use
`cmd.exe` or PowerShell 7. The results file is always UTF-8, and new results
cannot be added to one saved as UTF-16.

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
| The server wants a particular name, as many web servers do when scanned by address | add `--sni NAME`, as the report suggests |
| It is very slow (Clavesight waits up to 30 seconds for a slow reply) | add `--timeout 30s` |
| It wants a login first, as some VPN servers do on UDP | scan its TCP port |
| It refuses clients that keep connecting (MySQL, OpenSSH, strongSwan, VNC) | wait a few minutes, and scan less often |
| It serves one client at a time, as `openssl s_server` does | check it another way |
| The network loses packets (UDP scans) | scan again |
| A UDP port is silent, at every address of the name | it may be closed, or ignoring strangers: the report cannot say which |

If a server stops answering the offers that decide the post-quantum answer,
Clavesight asks once more. Still nothing, and the answer is "unknown", not
"no".

If the server no longer answers or accepts any connection, as when a firewall has blocked
your address, Clavesight stops there, and the report says that it stopped early.

Before you rely on something being absent:

- read the report's **problems** list;
- check it with another client, such as `openssl s_client`, especially for a
  missing post-quantum group;
- scan again after a few minutes.

There are two more limits: TLS 1.3 signature schemes are inferred, as the signature is
encrypted, and certificates are checked against **this** machine's trusted
authorities, so another machine may see a different result. A server of a kind
[not yet tried](TESTED.md) may behave in a new way; reports of such servers are
welcome.

### Keep your reports private

Keep reports and results files private, and share them with care. They name your systems
and say where each is weak, which would help an attacker as much as it helps you.

## All options

Clavesight has a command for each job, and each command has its own options.

| Command | What it does |
| --- | --- |
| `clavesight host` | scan the machine Clavesight runs on ([guide](HOST.md)) |
| `clavesight scan HOST PORT` | [scan a server](SERVERS.md), or a list of them |
| `clavesight HOST PORT` | the same as `clavesight scan HOST PORT` |
| `clavesight listen ADDRESS:PORT` | [wait for clients](LISTENING.md) and report what they offer |
| `clavesight report [FILE]` | [report on saved results](REPORTS.md) (`clavesight.jsonl` if no file is given) |
| `clavesight policy write` | print the built-in [policy](POLICIES.md) |
| `clavesight policy check POLICY FILE` | list the rules of a policy that decided nothing |
| `clavesight nmap-to-list FILE` | turn [nmap's output](SERVERS.md#from-nmap) into a list of targets |
| `clavesight version` | print the version |
| `clavesight licences` | print the licences of Clavesight and the libraries in it |

Add `--help` to any command to see its options, as in `clavesight scan --help`.
Options start with two dashes, and may go before or after the host and port.
`-h`, for help, is the only one-letter form.

### Options for scanning a server

| Option | What it does |
| --- | --- |
| `--targets FILE` | scan every target in a list; `-` reads standard input |
| `--parallel N` | with `--targets`: how many at once (default 4) |
| `--protocol NAME` | the [protocol](SERVERS.md#protocols) (default `auto`) |
| `--sni NAME` | TLS: the server name to send and to look for in the certificate, and the domain for XMPP |
| `--timeout TIME` | how long to wait for each reply (default `5s`) |
| `--redirect-check MODE` | make the [redirect request](SERVERS.md#https-redirects): `auto` (default), `on` or `off` |
| `--follow-redirects` | also scan where the server redirects, within its domain |
| `--quic-check MODE` | scan an advertised [HTTP/3](SERVERS.md#http3) service: `on` (default) or `off` |
| `--openvpn-key FILE` | an OpenVPN server's `tls-auth` or `tls-crypt` key, or for `tls-crypt-v2` a client's key or the server's |

The pages on [listening](LISTENING.md#reference) and on
[scanning a machine](HOST.md#reference) list those commands' options.

### Options for results and reports

| Option | What it does | Commands |
| --- | --- | --- |
| `--full` | print the full report, not only the summary; with `report`, every report after the overview | `scan`, `listen`, `host`, `report` |
| `--format FORMAT` | the report's format: `text`, `markdown`, `html`, `json`, `cbom`; `report` also has `csv`. With a scan, any but `text` prints the full report. At the screen, `html` and `markdown` are [saved to a file](REPORTS.md#choosing-the-output) | `scan`, `listen`, `host`, `report` |
| `--compact` | with `json` or `cbom`: one line | `scan`, `listen`, `host`, `report` |
| `--warning WORDS` | the warning to share a report with care, in `text` (including the short summary), `markdown` and `html`. `random` (the default) changes the words each time a web page opens, and is the usual words elsewhere; `fixed` is always the usual words, `off` leaves it out, and any other sentence is shown as it is | `scan`, `listen`, `host`, `report` |
| `--policy FILE` | judge with your own [policy](POLICIES.md) | `scan`, `listen`, `host`, `report` |
| `--save FILE` | the results file (default `clavesight.jsonl`); `-` writes JSON Lines to standard output, and cannot be used with `--full` or another `--format` | `scan`, `listen`, `host` |
| `--no-save` | save nothing | `scan`, `listen`, `host` |
| `--machine NAME` | the name to save for this machine | `scan`, `listen`, `host` |
| `--site NAME` | the network scanned; with `report` and `policy check`, use that site's results only | `scan`, `listen`, `host`, `report`, `policy check` |
| `--name NAME` | the full report of one server, client or machine | `report` |

A command refuses an option it does not have. An option that would do nothing
is also a mistake, such as `--compact` without `json` or `cbom`, `--warning` with `json`, `cbom` or `csv`, or
`--parallel` without `--targets`. So is a results file that cannot be written.

### Tab completion

Clavesight can complete commands and options when you press Tab.
`clavesight completion bash --help` says how to set it up; `zsh`, `fish` and
`powershell` work the same way.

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
