# Host scan: TLS libraries, Java and Windows

Encrypted connections are only as ready as the software that makes them. This page explains how `clavesight host` judges it, and helps you decide what to change.

SSH has [its own page](HOST-SSH.md).

## Contents

- [Quick start](#quick-start)
- [What is found](#what-is-found)
- [Reading the results](#reading-the-results)
- [Libraries](#libraries)
- [Java](#java)
- [Windows](#windows)
- [Programs with their own cryptography](#programs-with-their-own-cryptography)
- [Limits](#limits)
- [Reference](#reference)
- [Next](#next)

## Quick start

Run the scan, then make a web page of the report, using your machine's name:

```sh
clavesight host
clavesight report --name web01 --format html > web01.html
```

For more, [run it as administrator](HOST.md#run-it-as-administrator).

Look for **Software** in the **TLS** section and the **SSH** section. They list
each library and program that makes TLS (the encryption behind HTTPS) or SSH
connections, in a table for each kind (libraries, programs, runtimes such as
Java, services, settings), best first:

| Name | Post-quantum | Reason | In use by |
| --- | --- | --- | --- |
| OpenSSL 3.5.10 | ready | Supports ML-KEM | code, gnome-calendar, and others |
| BoringSSL in chrome | ready | Supports ML-KEM | Not seen running |
| Java 27.0.1.0.3 | ready | TLS offers X25519MLKEM768 | Not seen running |

In the web page, a "?" beside a reason explains it.

## What is found

| Kind | Examples |
| --- | --- |
| System libraries | OpenSSL and its providers, LibreSSL, AWS-LC, GnuTLS, NSS, libssh |
| Building blocks | Libgcrypt, Nettle, liboqs |
| Java | each installation, and libraries inside Java archives |
| Windows | SChannel, .NET, WinHTTP, installed programs |
| macOS | its own TLS, by version |
| Bundled copies | libraries that came inside an application |
| Built into programs | Go, Rust, Chrome, Electron, Node.js |
| Settings | crypto policy, FIPS mode, `openssl.cnf`, `java.security` |

Nothing found is ever run, only read.

## Reading the results

### Post-quantum

**Post-quantum** means safe against a future quantum computer. For a TLS
connection it depends on **ML-KEM**, a new way of agreeing encryption keys.

| Answer | Meaning |
| --- | --- |
| ready | it can use post-quantum key exchange |
| not ready | it cannot |
| unknown | it depends on something the scan cannot see; the reason says what |

The machine gets one answer for TLS and one for SSH: **ready** (all can),
**partly** (some can), **not ready** (none can) or **none found**. The JSON
report uses `yes`, `partly`, `no`, `unknown` and `none`.

A library can have ML-KEM and still not be ready. On RHEL 9,
OpenSSL 3.5 and GnuTLS 3.8.10 have it, but the `DEFAULT` crypto policy (the
system-wide list of what is allowed) does not allow it.

The answer takes into account:

| What | Effect |
| --- | --- |
| Version | each library and Java is judged on what it can do |
| Crypto policy | limits the system's OpenSSL, GnuTLS, NSS, libssh and SSH server; images have their own |
| FIPS mode | can remove ML-KEM (see below) |
| Settings | Java's, SChannel's and the SSH server's lists |

**FIPS mode** is a US government security setting. In it, Red Hat's OpenSSL
has ML-KEM only from 3.5 (RHEL 9's FIPS provider is 3.0.7), and Red Hat's
Java has none, nor do programs built with its Go 1.26 or older. GnuTLS and NSS
still use ML-KEM.

### Compliance

The **policy compliance** column is what your [security policy](POLICIES.md) says
about each item. It gives a reason when there is more to say than "no
post-quantum key exchange", such as *end of life*. For Java and Go it also
says what else is allowed, such as SHA-1 signatures. Kerberos goes by its
crypto policy list, or its settings (`krb5.conf`, a server's `kdc.conf`), in running
containers too. With no list set, nothing is shown.

### Where software came from

| Shown | Meaning |
| --- | --- |
| `(bundled copy)` | it came with other software, so system updates do not update it |
| `in chrome` | the library is built into that program's file |
| `(not from a package)` | installed by hand or by other software; system updates miss it |
| `(and 148 more names)` | one file with several names (hard links), listed once |

FreeBSD's `/rescue` tools are an example. The JSON report has every name, in
`other_paths`. In containers and images, each name is listed.

### The order, and the second table

The order is ready, unknown, not ready.

**Other cryptography libraries**, near the end of the report, lists what does
not count towards the answers: building blocks, copies not used for TLS and
libraries inside Java archives. They are still judged by the policy.

Botan and Mbed TLS also hold ordinary cryptography, and many programs
use only that: KeePassXC encrypts its database with Botan.
Clavesight lists a copy here only when it can show that:

| Library | Shown to be unused for TLS when |
| --- | --- |
| Botan | programs need it, and none takes a TLS function from it (Linux and FreeBSD) |
| Mbed TLS | programs need it, and nothing needs its TLS library, `libmbedtls` |

This needs a search of the whole disk, so `--search-path` turns it off.

**Other non-compliant findings** appear only for a finding that no section
shows.

## Libraries

### OpenSSL

| Version | Built-in policies |
| --- | --- |
| 3.5 and later | compliant |
| 3.0 to 3.4 | non-compliant: no built-in ML-KEM or ML-DSA |
| 1.1 and older | non-compliant: no longer supported (Red Hat still fixes 1.1 in RHEL 8) |

The report also shows each OpenSSL's providers (add-on modules, such as the
FIPS one) and its `openssl.cnf`: whether it follows the crypto policy, and any
TLS settings of its own.

In FIPS mode, Red Hat's OpenSSL loads two providers by itself, shown as
"loaded automatically". Other OpenSSL 3 copies ignore FIPS mode unless their
`openssl.cnf` switches it on, and a note says so.

A `libcrypto.dll` with no `libssl.dll` beside it, as OpenSSH for Windows
ships, cannot make TLS connections and does not count.

### GnuTLS, NSS and libssh

These follow their own lists in the crypto policy, not OpenSSL's. On AlmaLinux
10 in FIPS mode, libssh allows `mlkem768x25519-sha256` while the SSH server
does not.

**GnuTLS offers ML-KEM only when a setting asks for it.** It must also be
built with ML-KEM, from 3.8.8 on (Debian 13's is not).

| GnuTLS | Answer |
| --- | --- |
| allowed by Red Hat's or Fedora's crypto policy | ready |
| the system's copy, with no crypto policy | ready if `/etc/gnutls/config` asks for ML-KEM |
| an image's or a container's own copy | goes by the file or crypto policy there |
| a bundled copy | unknown: its settings cannot be told |

To ask for it there, put this under `[overrides]`:
`default-priority-string = NORMAL:+GROUP-X25519-MLKEM768`. A program can also choose itself.

### Botan and wolfSSL

These read **unknown** even when they have ML-KEM. The reason matters for any software.

A connection starts with the client listing the **groups** (methods of key
exchange) it can use. It also guesses the server's choice, and
sends its half of that exchange at once, called a **key share**.

A library can list ML-KEM but guess an older, classical group. Many servers
simply accept the guess. The connection is then classical, although both sides
could have used ML-KEM.

| Library | What it does | Answer |
| --- | --- | --- |
| Botan 3.7 and later | lists ML-KEM, guesses classical | unknown |
| wolfSSL 5.8 built with ML-KEM | the same | unknown |
| Botan 3.6 | does not list ML-KEM unless asked | not ready |
| wolfSSL without ML-KEM, or 5.7 and earlier | cannot use standard ML-KEM | not ready |

To be safe with every server, the program or its settings must ask the library
to guess ML-KEM first. (Tried with an OpenSSL 3.5 server, December 2026.)

### LibreSSL

4.3 and later is ready. 4.2 and earlier is not.

### AWS-LC

Amazon's library can use OpenSSL's file name, `libcrypto.so`.

| AWS-LC | Answer |
| --- | --- |
| 1.68 and later | ready |
| 1.36 to 1.67, and FIPS 3 | unknown: offers ML-KEM only if asked |
| earlier, and FIPS 2 | not ready |

## Java

Clavesight finds Java through `JAVA_HOME`, the usual Java folders, the Windows
registry and the disk search. For each it shows the version, vendor, package,
security providers, the list of trusted certificate authorities and whether it
follows the crypto policy.

| Java | Built-in policies |
| --- | --- |
| 27 and later | compliant: offers ML-KEM in TLS by default |
| 8 to 26 | non-compliant: no ML-KEM in TLS, unless the vendor added it |
| 7 and older | non-compliant: no TLS 1.3 |

Java 24 to 26 have ML-KEM and ML-DSA only for programs to call, not in TLS.

**The version is not the whole story.** Vendors are adding ML-KEM to older
versions, such as 25.0.5, so Clavesight reads Java's own TLS code:

| ML-KEM group | Answer |
| --- | --- |
| not there | not ready, whatever the version |
| on by default | ready |
| there, but off by default | not ready: programs must ask for it with `jdk.tls.namedGroups` |
| there, but the default cannot be read | unknown, so non-compliant: scan a server that runs on it |
| code cannot be read | decided by the version |

Two settings can remove ML-KEM. In Red Hat's FIPS mode, Java cannot use it.
`jdk.tls.disabledAlgorithms` can refuse X25519MLKEM768 or TLS 1.3.

### Other weaknesses

Java has no list of what it allows. Its settings file, `java.security`, lists
what is **switched off**: `jdk.tls.disabledAlgorithms` for connections and
`jdk.certpath.disabledAlgorithms` for certificates. Anything not listed
can be used.

Clavesight checks those two lists for twelve known weaknesses, such as TLS
1.0, SHA-1 signatures and small keys. It reports each as disabled, partly
disabled or allowed in the JSON report, and the policy judges any not
fully disabled.

### Bouncy Castle

Bouncy Castle is a Java library. Its **TLS part** (`bctls`) can replace Java's
own TLS, so it has its own row and counts in the TLS answer:

| Version | Answer | Policy rule (verdict) |
| --- | --- | --- |
| 1.87 and later | ready | `Bouncy-Castle-TLS-with-ML-KEM` (compliant) |
| 1.81 to 1.86 | ready | `Bouncy-Castle-TLS-ML-KEM-after-classical` (compliant, but not preferred) |
| 1.80 and older, or the FIPS edition | not ready | `Bouncy-Castle-TLS-without-ML-KEM` (non-compliant) |

With 1.81 to 1.86, a client gets ML-KEM only from a server that prefers it,
such as OpenSSL 3.5. As a server, every version from 1.81 gives ML-KEM to a
client that asks for it first.

The **algorithms part** (`bcprov`) is judged on whether it has ML-KEM:
`Bouncy-Castle-with-ML-KEM` or `Bouncy-Castle-without-ML-KEM`. It does not
count towards the answers, as a program does its TLS through Java unless it
chooses otherwise.

## Windows

### SChannel

SChannel is Windows' own TLS. IIS, Remote Desktop, SQL Server, PowerShell and
many other programs use it. The report shows, as a network scan would:

| Shown | Notes |
| --- | --- |
| TLS versions, as server and as client | an unset version has the default for that Windows build |
| Cipher suites, groups, signatures | in Windows' order, from group policy if set |
| Smallest key sizes | only when suites that use them are on |

Windows Server 2025 and Windows 11 24H2 and 26H2 have TLS 1.0 and 1.1 on by
default. The Server 2028 preview (build 29706) has them off, and Clavesight
assumes the same for later builds.

Registry switches made by hardening tools are applied, and a suite they turn
off shows as disabled. The `SHA512` switch is shown but not applied.

A program can ask for less than SChannel allows. To prove what a service
offers, scan it over the network.

### Windows' cryptography

The report gives the versions of Windows' cryptography files and the
algorithms Windows offers programs (through CNG). This shows whether it has
ML-KEM and ML-DSA, as recent updates of Server 2025 and Windows 11 24H2 do.
SChannel uses them only if its groups name them and TLS 1.3 is on.

### .NET Framework

Programs built for .NET Framework 4.5.2 or older (4.6.2, before 4.8 is
installed) choose their own TLS version and never use TLS 1.3, where ML-KEM is.

| Found | Effect |
| --- | --- |
| `SystemDefaultTlsVersions` and `SchUseStrongCrypto` are 0, or .NET 3.5 is installed | counts as "no" |
| neither is set | a note only |
| an old program, and neither is 1 | listed as staying below TLS 1.3 |
| a program whose `.config` turns both off | the same |

To fix it, set `SystemDefaultTlsVersions` to 1 for 64-bit and 32-bit. Newer .NET (formerly .NET Core) follows the machine's
settings.

### WinHTTP

Many installers, updaters and scripts use WinHTTP for HTTPS. If the registry
value `DefaultSecureProtocols` is set without TLS 1.3, those programs never
use ML-KEM, and the answer is "no".

### Installed programs

The report lists installed programs that bring their own cryptography, such as
browsers, Java, Python and PuTTY, with version and publisher. Programs
installed for one user are seen only if that user is logged on or has a
program running.

## Programs with their own cryptography

The disk search looks for software that does not use the system's libraries:

| Looked for | Notes |
| --- | --- |
| Bundled libraries | OpenSSL, LibreSSL, AWS-LC, GnuTLS, wolfSSL, Mbed TLS |
| OpenSSL, LibreSSL or AWS-LC built into programs | Node.js, Python's `cryptography` package and others |
| Rust programs (rustls) | ready depends on how it was built |
| Chrome, Edge and Electron apps | BoringSSL |
| Erlang's TLS (RabbitMQ, CouchDB) | ready depends on its version and the OpenSSL it was built with |
| SSH libraries for Python, Node.js, Ruby, PHP and .NET | Paramiko, AsyncSSH, ssh2, Net::SSH, phpseclib, SSH.NET |
| Go programs | version, whether they use TLS, and their TLS defaults |
| SSH programs | PuTTY, WinSCP, FileZilla, MobaXterm, Dropbear, Windows' `ssh.exe` |
| Java archives | Bouncy Castle, Conscrypt, Tink and others |

**Count an old bundled copy as a real problem.** An old Node.js has no ML-KEM
whatever the system's OpenSSL has. Python's `cryptography` copy is listed but
not counted, as Python's own TLS uses the system's OpenSSL.

**A new Go can keep old defaults, and `GODEBUG` can change them.** Docker built
with Go 1.24 had ML-KEM switched off and TLS 1.0 allowed;
`GODEBUG=tlsmlkem=1` turns it back on. `tlskex=pq` (Go 1.26.12, 1.27.5 and later) accepts
nothing classical. Run as root, Clavesight reads only
[Go's own settings](HOST.md#settings-given-to-running-programs) from a running Go program's environment. A Go program is compliant if it offers ML-KEM.

The search for code built into programs reads every program over 1 MB,
so it is slow.

## Limits

- **Other software with its own TLS or SSH may be missed.** The scan judges the
  software listed on this page. Most programs leave TLS to one of these or to Windows; a few do not. To find out,
  [scan the server over the network](SERVERS.md), or use
  [listening mode](LISTENING.md) for a client.
- **Settings a program sets for itself are not seen:** Java's `-D` options,
  groups chosen in code, or .NET's `ServicePointManager.SecurityProtocol`.
- **Some built-in cryptography is missed:** Rust programs built without source
  paths, and OpenSSL built without its version text.
- **Packed programs hide their contents,** such as KiTTY's main program.
- **A renamed ("shaded") library** in a Java archive is found only if it keeps
  its original package path.
- **A Java archive with far more packed inside it than its own size** is read
  only in part, and counted under "Not readable" in WHAT WAS SEARCHED. Clavesight
  unpacks at most 16 times an archive's size (plus 4 MB) from it, so that a
  file made to unpack to gigabytes cannot hold up the scan.
- **Windows users who are not logged on** are not looked at.
- **macOS libraries** are not read.
- **FIPS mode inside a container** is the host machine's setting.

## Reference

### Libraries looked for on the system

| System | Folders searched |
| --- | --- |
| Linux | `/etc/ld.so.conf` folders, `/lib`, `/usr/lib` and their variants |
| FreeBSD | `/lib`, `/usr/lib`, `/usr/local/lib` |
| Windows | `System32`, `SysWOW64` and the folders on `PATH` |

A version that cannot be trusted is shown as "not known".

### Packages

| System | Asked | Example |
| --- | --- | --- |
| RHEL family | `rpm` | `openssl-libs 1:3.5.9-1.el9_9` |
| Debian, Ubuntu | `dpkg` | `libssl3t64 3.5.10-1~deb13u1` |
| Alpine | `apk` | `libcrypto3 3.5.10-r0` |
| Arch Linux | `pacman` | `openssl 4.1.1-1` |
| FreeBSD | `pkg` | ports only; the base system is not packaged |
| Windows | registry | installed programs only |

Other cryptography packages are listed in the JSON report and the CBOM, and
are not judged on their own.

### Policy rules

The built-in policy also judges GnuTLS, NSS, Libgcrypt and libssh by version,
and Mbed TLS by whether it has ML-KEM or ML-DSA. Nettle and liboqs are listed
but not judged. Change any of this in the `host` section of a
[policy file](POLICIES.md).

## Next

- [Scan this machine](HOST.md): run the scan and read the summary.
- [SSH](HOST-SSH.md): the SSH server, client and keys.
- [Services](HOST-SERVICES.md): check what your servers really accept.
