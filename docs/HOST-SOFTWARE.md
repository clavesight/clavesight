# Host scan: TLS libraries, Java and Windows

How `clavesight host` judges the software on a machine that makes encrypted
connections, and what it looks for on the disks.

### TLS and SSH software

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

### Post-quantum readiness of the machine

**Post-quantum readiness** is worked out as one answer for
TLS (can this machine's TLS stacks negotiate ML-KEM?) and one for SSH
(can its SSH use a post-quantum key exchange?), each *ready* (every stack
found can), *partly* (some can), *not ready* (none can) or *none found*,
the same words as the readiness report and its CSV. The JSON report and
the readiness report's `-report json` use short fixed values for programs:
`yes`, `partly`, `no`, `unknown` and `none`. Both
are in brackets on the first summary line, and each stack, with why, is a
row of *TLS and SSH software* (the JSON report has them under
`pq_readiness`; a results file holds `readiness_facts` instead, what the
answer is worked out from). For example, on RHEL 9 OpenSSL 3.5 and
GnuTLS 3.8.10 have ML-KEM, but the DEFAULT crypto policy allows no
ML-KEM group, so both say "not ready" for that reason. The answer takes into
account:

- each library's version, and for GnuTLS whether it was built with
  ML-KEM and whether a crypto policy switches it on (see below);
- the crypto policy, for the distribution's own OpenSSL, GnuTLS, NSS,
  libssh and OpenSSH server;
- FIPS mode: Red Hat's OpenSSL then uses its FIPS provider, which has
  ML-KEM only from 3.5 (RHEL 9's is 3.0.7). GnuTLS and NSS do negotiate
  ML-KEM in FIPS mode (checked on AlmaLinux 10); Red Hat's Java does not;
- Java's version and settings, Go programs and bundled copies found by
  the disk search, and on Windows SChannel's groups;
- the OpenSSH server by its settings (see [SSH](HOST-SSH.md)).

### Libraries with their own lists

**GnuTLS, NSS and libssh** use their own lists from the crypto policy
(`gnutls.config`, `nss.config`, `libssh.config`) when it has them, not
OpenSSL's: on AlmaLinux 10 FIPS libssh allows `mlkem768x25519-sha256` and
the OpenSSH server does not. The lists, and the OpenSSH client's, are shown
and classified with the rest of the policy.

**Botan and wolfSSL** read "unknown" even when they have ML-KEM. The reason
is a detail of how a connection starts, which is worth knowing because it
applies to any software, not only these two.

When a program connects with TLS 1.3, its first message does two things.
It lists the key exchange methods it can use, called *groups* (X25519 and
P-256 are classical ones; X25519MLKEM768 is a hybrid that adds ML-KEM). It
also guesses which group the server will pick, and sends its half of that
exchange straight away. That half is the *key share*. The guess saves a
round trip: if the server agrees, it can answer at once and the connection
carries on. If the server would rather use a different group from the
client's list, it sends back a "retry" message, and the client starts again
with a key share for the group the server chose.

What matters for ML-KEM is the guess. A library can list ML-KEM and still
guess a classical group. The server then sees a key share it can accept, and
OpenSSL's server, the one tried, simply takes it. The connection is
classical, and traffic recorded today could be read once quantum computers
exist, although both sides could have used ML-KEM. ML-KEM is used only if
the server insists on it, which makes it ask for a retry, or if the program
tells the library to guess it. OpenSSL 3.5's own client guesses X25519MLKEM768
by default, which is why it is judged differently.

Real handshakes (against OpenSSL 3.5's server, December 2026) showed this:

- **Botan 3.7 and later, and wolfSSL 5.8 built with ML-KEM,** list ML-KEM but
  guess x25519 or P-256. An ordinary server gives a classical exchange. A
  server that allows only ML-KEM gets it, after the retry.
- **Botan 3.6** has ML-KEM but does not list it unless the program using it
  asks, and fails against a server that requires it.
- **wolfSSL built without ML-KEM,** and the draft Kyber of wolfSSL 5.7 and
  earlier (whose group numbers no other software uses), cannot reach a server
  that requires ML-KEM at all, and read "no".

Clavesight reads "unknown" for the first two because the answer depends on the
server and on the program. To make the connection safe whatever the server,
the program or its configuration must ask the library to guess ML-KEM first.

**GnuTLS offers ML-KEM only when a setting asks for it.** Its default
priorities in 3.8.8 to 3.8.14 name no ML-KEM group. Red Hat's and Fedora's
crypto policy adds them. Without a crypto policy, the system's GnuTLS is
therefore "no", to be fixed by a setting, even when the library was built
with ML-KEM; its own config file (`/etc/gnutls/config`) is not read. A
bundled copy, or one inside a container image, is "unknown", as its
settings cannot be told. A program can also name the groups itself.

### .NET Framework and WinHTTP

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
  with ML-KEM, a build option of 5.8.0 and later: the draft Kyber of earlier
  releases does not count; both then read "unknown", see below), chiefly on
  whether they have ML-KEM; GnuTLS 3.8.8 or later also needs to have
  been built with ML-KEM (Red Hat's is, Debian 13's is not), which
  Clavesight reads from the library file;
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
  (Oracle lists 17.0.22, 21.0.14 and 25.0.5), so Clavesight does not go
  by the version alone: it looks for `X25519MLKEM768` in the Java's own
  TLS code (`lib/modules`, or Java 8's `jsse.jar`), with the classic
  group's name as a check that the code was readable. Without it, the
  answer is "no", whatever the version. With it in Oracle's Java 25.0.5 or a
  later update of 25, the answer is "yes": 25.0.5.1 offers and accepts
  X25519MLKEM768 with no settings, and it is judged like Java 27. With it in
  any other Java older than 27, the answer is *unknown*, "backported; whether it is on by default is not
  known", and the policy rule `Java-TLS-ML-KEM-backported` makes it
  non-compliant until that is checked (with `jdk.tls.namedGroups`). When
  the code cannot be read (a `jlink` image compressed), the version
  decides. A program can also choose its own groups with
  `-Djdk.tls.namedGroups=…`, but that is set when the program starts, not
  in a file, so Clavesight cannot see it. That is the program's choice,
  not the machine's, so the report says nothing about it. Java is never run:
  everything is read from its files, including every settings file
  `java.security` brings in, so the settings shown are those in force.

  Java only lists what it *refuses* (`jdk.tls.disabledAlgorithms`,
  `jdk.certpath.disabledAlgorithms`), so Clavesight checks those lists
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
    Clavesight assumes that for any build from 29706 up;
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

### The disk search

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
  paths are not found. Another copy of Clavesight (one downloaded for another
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
  in [Certificates and keys](HOST-CERTIFICATES.md);
- **Go programs**, which carry their own TLS rather than the system's.
  For each: the Go version, whether it uses TLS at all, Go's FIPS module
  if built in, and the TLS defaults recorded in the program. A program
  built with a new Go can still keep old defaults: Docker built with Go
  1.24 has post-quantum key exchange switched off, and TLS 1.0 for
  servers, RSA key exchange, 3DES and RSA keys under 1024 bits switched
  back on. Each such default is checked and classified. A program can
  still change these when it runs; the report gives its defaults.

Packages are read with `rpm`, `dpkg-query`, `apk` or FreeBSD's `pkg`, and
on Windows from the registry; on other systems the versions come from the
library files alone, and a note says so. macOS libraries and packages are
not read yet.

## Next

- - [Scan this machine](HOST.md): run the scan and read the summary.
- [SSH](HOST-SSH.md): the SSH server, client and keys.
