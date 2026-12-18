# How Clavesight works

This document explains what Clavesight looks at, how it finds it, and why
it does it that way. It is for readers who want to trust (or question) a
report, not only read it. How to run the program is in the
[user guide](README.md); which products it has been tried against is in
[TESTED.md](TESTED.md).

---

## Contents

1. [The ideas behind every scan](#the-ideas-behind-every-scan)
2. [Facts, policy and readiness](#facts-policy-and-readiness)
3. [Scanning a server over the network](#scanning-a-server-over-the-network)
4. [Listening mode: scanning clients](#listening-mode-scanning-clients)
5. [Scanning a machine (`clavesight host`)](#scanning-a-machine-clavesight-host)
6. [What is in use, and why two checks are made](#what-is-in-use-and-why-two-checks-are-made)
7. [Connecting to the listening services](#connecting-to-the-listening-services)
8. [Services' TLS settings](#services-tls-settings)
9. [Results, history and the CBOM](#results-history-and-the-cbom)
10. [What Clavesight does not do](#what-clavesight-does-not-do)
11. [How Clavesight is tested](#how-clavesight-is-tested)
12. [Next](#next)

---

## The ideas behind every scan

- **Look, never change.** Clavesight never logs in to a server, never
  completes a login, and changes nothing on the machine it scans. It
  installs nothing and writes only the files you ask for.
- **Never run what it finds.** On a machine, programs such as `java`,
  `openssl`, `sshd` or `node` are only read as files, never started. The
  only programs it runs are fixed system tools, from fixed system folders,
  never found through `PATH`: the package managers; `zfs` on Linux, to list
  the datasets of stopped containers; `procstat`, `sockstat` and `devinfo`
  on FreeBSD; `ioreg` on macOS; and PowerShell on Windows, to ask about
  BitLocker.
- **Few connections.** Some servers block a client that opens too many
  part-finished connections (MySQL and MariaDB after 100, some VNC servers
  after 5). A network scan normally makes 50 to 80 connections, and fewer
  where a protocol allows.
- **A problem goes into the report; it does not stop the scan.** A file
  that cannot be read, a server that stops answering or a missing right is
  recorded as a problem or a note, and the rest of the scan carries on.
- **One program file.** There is no database, no helper program and
  nothing to install, so the same file can be carried from machine to
  machine.

---

## Facts, policy and readiness

Every report is built in three layers, kept apart on purpose:

1. **Facts.** The scanners record only what they saw: "this server accepts
   the X25519MLKEM768 group", "this is OpenSSL 3.0.7 in this file, from
   this package".
2. **Policy.** A policy file (JSON) gives each fact a classification:
   *recommended*, *acceptable* or *non-compliant*. Rules change more often
   than code, so they live in a file you can edit
   (`clavesight -write-policy` prints the built-in one). The built-in policy
   is a post-quantum policy: classical public-key cryptography (RSA, ECDSA,
   X25519 and so on) is non-compliant whatever its size, because a large
   enough quantum computer breaks all of it.
3. **Readiness.** The yes / partly / no answer to "is this ready for
   post-quantum cryptography?" is worked out from the **facts**, never from
   the policy. A policy file can change how findings are coloured, but it
   cannot make a machine look ready when it is not.

Where each layer appears:

| Output | Facts | Policy classifications | Readiness answers |
|---|---|---|---|
| Text, Markdown and HTML reports | yes | yes | yes |
| JSON report | yes | yes, in a `verdicts` section of their own, with the name of the policy used | yes (host scans) |
| Results file | yes | no | yes (host scans) |
| CBOM | yes | no | no |

The CBOM holds facts only. It is meant to be passed to other systems, which
apply their own policy, and a CBOM made from many machines' results would
otherwise mix the verdicts of whatever policies those scans used. The one
kind of rating it keeps is each algorithm's strength from published tables:
`classicalSecurityLevel` (NIST SP 800-57) and `nistQuantumSecurityLevel`
(FIPS 203 and 204), which are standard CycloneDX fields. Reports made later
from a results file work the readiness answers out again from the facts.

In the code, the scanners' report types hold facts only. The policy reads a
report and returns its verdicts beside it, each one naming what it judges by
a *part* and an *item* (the `internal/data/report/judgement` package); it never writes into
the report. The text, Markdown and web page writers read both, which means a report can
be judged again, by another policy, without being scanned again.

---

## Scanning a server over the network

### Choosing the protocol

The name is looked up once, so every probe reaches the same address. Many
services speak first (SSH, SMTP, IMAP, POP3, FTP, MySQL), so Clavesight
waits two seconds for a greeting and recognises it. A silent service is
judged by its port number, and otherwise treated as TLS. Labels such as
"LDAPS" that come only from the port number are guesses, and the report
says so. `-protocol` overrides all of this.

### TLS

TLS is where most post-quantum work is happening, so it gets the most
thorough scan.

- **How:** Clavesight writes its own TLS opening messages (ClientHellos)
  rather than using Go's TLS library, which cannot offer only chosen
  signature schemes and has no classic Diffie-Hellman. It never completes a
  handshake.
- **Versions, cipher suites, groups and signature schemes** are found by
  offering a list, noting what the server picks, removing that and asking
  again. This finds everything with few connections.
- **TLS 1.3 groups, including ML-KEM:** Clavesight sends no key, so the
  server has to name the group it wants. This means no post-quantum keys
  have to be made to find out whether ML-KEM is accepted.
- **TLS 1.3 signature schemes** are encrypted in the server's reply, so
  they are found by offering one family at a time. These results are
  inferred, and the report marks them as such.
- **Older TLS curves** are tested in groups rather than one at a time,
  because some servers would then also change the certificate they send.
- **Preference:** each list is offered a second time in reverse order. If
  the server still picks the same first item, it enforces its own order,
  and the report shows that order. A server that ranks a classical group
  above a post-quantum one gets a finding.
- **Certificates** are checked against the system's trusted roots, with the
  name checked separately so the root is known even when the name does not
  match.
- **STARTTLS** protocols (SMTP, IMAP, LDAP, PostgreSQL, XMPP and others)
  first have the plain conversation that leads to TLS, on every connection.
  SQL Server carries TLS inside its own packets and is scanned twice, as its
  two modes can differ.
- **HTTPS redirects:** on usual web ports one `GET /` request shows where
  users are sent, which may be another server. It is not made on unusual
  ports, because a different kind of service there (a printer, a logging
  service) might print or keep it.

### SSH

The server's first message lists every algorithm it supports, so one
connection gives the key exchanges (including `mlkem768x25519-sha256` and
`sntrup761x25519-sha512`), ciphers and MACs. One part-finished handshake
for each host key type fetches the host keys.

### IKE (IPsec VPNs)

Only the first, unencrypted exchange is used. Clavesight proposes an
algorithm together with a key for a *different* group. A reply of "wrong
key" means the algorithm is accepted, and "no proposal chosen" means it is
not. No real keys are made and the server keeps no state. ML-KEM is
tested the same way, as the first exchange and as an additional one. If it is accepted, one more
offer of the groups without it shows whether it is required: only an
explicit refusal counts, so a lost reply never makes a server look
protected.

### QUIC and DTLS

These are TLS carried over UDP.

- **QUIC** is encrypted from its first packet, so Clavesight completes
  real handshakes with Go's QUIC and TLS code, one for each group. It can
  only test the groups Go knows, and no signature schemes.
- **DTLS** is scanned with the same code as TLS. A translating layer turns
  each TLS message into its DTLS form and back.
- **Silence:** over UDP a refusal is often silence, so the wait follows the
  measured round trip time. A silent probe is asked again once, so that a
  lost packet is not taken for a refusal.

### Other protocols

- **OpenVPN:** TLS inside OpenVPN's control channel, scanned with the TLS
  code. With `tls-auth` or `tls-crypt` the server's key file is needed. The
  key is never reported.
- **VNC:** the security types are listed before any login. VNC servers
  block repeated connections, so at most two connections are made and the
  TLS part is one handshake.
- **RDP:** TLS after RDP's own short opening exchange.
- **Oracle Net and PPTP** are only recognised. Neither has public-key
  cryptography to list, so each is classified as a whole.

### Lists of servers and nmap

`-targets` reads a plain list of servers. Clavesight does not scan nmap's
output directly: "scan every open port" would probe printers and
industrial or medical equipment, which can misbehave. Instead
`clavesight nmap-to-list` turns nmap's XML into a list for a person to read
and edit, with risky ports already commented out. The edited list is the
scope of the scan, and can be kept as its record.

---

## Listening mode: scanning clients

`-listen` turns the scan round. Clavesight waits for a client to connect,
reads its first message (the TLS ClientHello, SSH's algorithm list or IKE's
first proposal), records what it offers, and then refuses politely. For
STARTTLS protocols it plays the server only as far as the start of TLS.
Passwords are never asked for or recorded.

This matters because a client's offer is what decides post-quantum
protection for the connections it makes, and a client cannot be scanned
from outside.

---

## Scanning a machine (`clavesight host`)

A network scan sees only what a service shows on the network.
`clavesight host` runs **on** the machine and looks at the software
itself: which cryptographic libraries and runtimes are installed, what each
can do, which programs use them, and how the system is set up. It works on
Linux, FreeBSD and Windows, and partly on macOS. It never logs in to
another machine; to cover many machines, run it on each with the same
results file.

### Library files

The folders the system's loader uses are searched first:

| System | Folders |
| --- | --- |
| Linux | those in `/etc/ld.so.conf`, plus `/lib`, `/lib64`, `/usr/lib`, `/usr/lib64` and the multi-architecture folders |
| FreeBSD | `/lib`, `/usr/lib`, `/usr/local/lib` |
| Windows | `System32`, `SysWOW64` and the folders on `PATH` |

The libraries recognised include OpenSSL (and its providers), LibreSSL,
GnuTLS, NSS, Libgcrypt, Nettle, libssh and liboqs. **The version is read
from the file without loading it:** from the version text inside it, from
a Windows file's version resource, or (for libraries with neither) from
the package named after the library. A version does not always settle
the question: GnuTLS 3.8.8 and later has ML-KEM only when built with an extra library, and offers it only when a setting asks for it (see [GnuTLS, NSS and libssh](HOST-SOFTWARE.md#gnutls-nss-and-libssh)). The file is therefore also searched for the ML-KEM group names.

### The disk search

Software often brings its own cryptography, and a machine whose system
libraries are ready can still run a bundled copy that is not. That is why all local
disks are searched, always. Caches are left out unless
`-include-caches` is given, as they hold downloads rather than installed
software. Pseudo, network and removable file systems are left out, and so
is anything `-skip-path` names. Symbolic links are not followed. The search
finds:

- **bundled copies** of the libraries above, under any system's file names;
- **OpenSSL built into programs**, such as Node.js and Python's
  `cryptography` package, found by the build text OpenSSL leaves inside;
- **BoringSSL** in Chromium, Chrome and Electron apps, **rustls** in Rust
  programs, and **wolfSSL** and **Mbed TLS**, found by text their code
  leaves in the program (source paths, cipher suite names). For rustls,
  ML-KEM depends on which crypto provider it was built with;
- **Go programs**, from the build information every Go program carries: the
  Go version, whether it uses TLS, and any settings that undo Go's
  post-quantum defaults;
- **Java installations** and **cryptography libraries inside Java archives**
  (Bouncy Castle and others, including archives inside archives). Bouncy
  Castle's TLS part counts as a TLS stack: two of its class files say
  whether it offers `X25519MLKEM768`, and whether first;
- **SSH clients** with their own cryptography, such as PuTTY and WinSCP;
- **.NET programs** whose target framework or settings keep them below
  TLS 1.3.

Every program and library found is also read for the libraries it links
(see [below](#what-is-in-use-and-why-two-checks-are-made)).

### Packages

The machine's own package manager (`rpm`, `dpkg-query`, `apk` or `pkg`) is
asked which package owns each file found, and which cryptography packages
are installed. On Windows, the registry's list of installed programs is
used. No package database is read directly. Both versions are kept: the
**upstream version** in the file says what the library can do, and the
**package version** identifies the build. Distributions such as Red Hat
backport fixes without changing the upstream version, and security
advisories and FIPS validations refer to package builds.

### System settings

Settings often say more than versions do.

- **FIPS mode**, and **Red Hat's crypto policy**: its name, and the groups,
  signature schemes and SSH algorithms it gives each library.
- **`openssl.cnf`**: which providers are switched on, and whether the crypto
  policy is brought in.
- **The OpenSSH server and client:** the version from the program file, and
  `sshd_config` / `ssh_config` read the way OpenSSH reads them (first value
  wins, `Include` followed, `Match` ends the global settings). Host keys,
  host certificates and trusted certificate authorities are read too.
  Microsoft's OpenSSH build is judged by its own rules, as its version
  numbers do not match upstream's.
- **Windows SChannel and CNG:** protocols, cipher suites, groups, signature
  schemes and minimum key sizes, with Windows' defaults where nothing is
  set; and the .NET Framework settings that decide its TLS versions.
- **Java:** each `java.security` file, read the way Java reads it, and Java's
  own TLS code searched for the ML-KEM group (vendors backport it to
  versions that would otherwise lack it).
- **VPN software and settings** for strongSwan, Libreswan and WireGuard on
  Linux and FreeBSD. A VPN that only connects out is invisible to a network
  scan. The software is judged by its version (ML-KEM from strongSwan 6.0 and
  Libreswan 5.4). For IPsec, "ready" means every proposal *requires* ML-KEM. WireGuard
  always uses X25519, so it is ready only when every peer has a preshared
  key.

### Certificates and trust stores

- **Trust stores:** the system's list of trusted root certificates, each
  OpenSSL's, each Java's, and lists bundled in applications (Python's
  `certifi`, Node.js, Chromium, some Go programs). Roots added locally or
  refused are marked. The text report lists only the roots that need
  attention or were not supplied with the system; the JSON report and the
  CBOM have every root, so when a certificate authority is distrusted they
  show which machines still trust it. A private certificate authority is
  known only to the machines that trust it, and its roots let the
  environment CBOM complete server chains.
- **The machine's own certificates:** those in the usual certificate folders
  and those named in the settings of common services (nginx, Apache,
  Postfix, PostgreSQL and others), and on Windows the machine's certificate
  stores, Remote Desktop's and IIS's. For each certificate the report gives
  the key, the signature, the chain and **where the private key is** (a
  file, the TPM, a smart card). Private keys are never opened: a key file
  is only checked to exist.

### Private key files

For the list of key files, Clavesight reads a key file a byte at a time and
stops before the secret. It takes the kind of key from what comes first: the
PEM label, the public modulus of an RSA or DSA key, the algorithm of a PKCS #8
key, or the public key that OpenSSH and PuTTY files keep in clear. For an EC
key in OpenSSL's own form, the curve follows from the key's length. An SSH key
with its `.pub` file beside it is not opened. The operating system still reads
whole disk blocks into its cache. In a file that holds certificates too, the
key's lines are passed over, neither decoded nor kept.

OpenPGP package-signing keys are read by Clavesight itself. A composite key is
judged by its ML-DSA half, and encryption subkeys are left out.

### Containers

Container images and stopped containers are searched as files, and named
by reading the container tools' own records (Docker, Podman, Incus,
containerd and so on). A path inside a container is followed the way the
container would see it, never out to the host. For running containers, the
services' certificates are read through the container's own view of its
files. Nothing in a container is run.

### Disk encryption and the TPM

- **Disk encryption** (LUKS on Linux, BitLocker on Windows): the question is
  whether a volume can be unlocked with public-key cryptography, which a
  quantum computer could break. Tang servers, PKCS #11 tokens, certificates
  and a TPM 1.2 do use it. Passphrases, recovery keys, FIDO2 and TPM 2.0
  sealing do not. The data itself is encrypted with a symmetric cipher.
- **The TPM** (security chip) is named, with its version and maker, by one
  fixed read-only question to the chip. No current chip has post-quantum
  algorithms, so this is for information only.

### Running without root

Missing rights are a finding, not a failure. What could not be read is
listed, and the report says when it was run without root or
administrator rights. Some answers are less complete without them; for
example, other users' programs cannot be seen as running.

---

## What is in use, and why two checks are made

A library on the disk may never be used. A report that counted everything
would bury the copy that matters under copies that do not. Each library
and runtime is therefore marked with how it is used, from two separate checks:

| Mark | Meaning |
| --- | --- |
| **listening** | a running program that has it loaded is listening for network connections |
| **running** | a running program has it loaded |
| **needed by** (linked) | nothing running has it loaded, but programs installed on the disk are built to load it |
| **not seen** | neither check found a user |

### The running-programs check

The running programs are listed, with the files each has loaded and the
TCP ports it listens on and the UDP ports it receives on (a UDP socket
connected to nothing, outside the range a client sends from). On Linux this comes from `/proc`, on FreeBSD
from `procstat` and `sockstat`, and on Windows from the system's process
and connection tables. Command lines (`procstat -ac` on FreeBSD) are read only for Java programs (below). Windows protects some
processes even from an administrator: the files they have loaded are not
known, but their names and ports are. A scan without root still lists every
listening port. FreeBSD names the program of each; Linux does not say which
process another user's port belongs to, so it is shown as "unknown program"
and is connected to only if its number is well known.

### The link check

Each program and library found by the disk search is read for the list of
libraries it is built to load: an ELF file's `NEEDED` entries on Linux and
FreeBSD, and a Windows file's import and delay-load import tables. Each
name is then looked for the way the system's loader would look for it, so
the right copy is found. `ldd` is never used, because it can run the
program.

### Why both checks are made

The link check says what a program *could* load if it ran. The
running-programs check says what *is* loaded right now. Neither can stand
in for the other.

1. **Many programs load their crypto library in a way the link check cannot
   see.** The link check reads the list of libraries named in a program's
   file. Some programs instead load a library by name while they run, so it
   never appears in that list. For example, .NET on Linux loads `libssl`
   this way, NSS loads its own cryptographic parts this way, OpenSSL loads
   its providers and engines this way, and so does Python's `ctypes`. A
   running process shows what was actually loaded, however it got there.

2. **A library replaced on disk can still be running.** After an update, a
   program started before it keeps the old copy in memory until it is
   restarted. Only the running-programs check sees that old copy. Run as
   root on Linux, Clavesight reads the copy in memory and judges it on its
   own: it may lack ML-KEM while the file on disk has it.

3. **The link check does not cover everything.** It reads only what the disk
   search reached, so folders left out with `-skip-path`, outside
   `-search-path`, or in caches are not read. Snap and Flatpak packages are
   skipped on purpose, as they carry their own libraries. A running program
   is seen wherever it came from.

4. **"Listening" is the most important answer, and only the running check
   can give it.** A library inside a program that accepts network
   connections is what an outsider can reach, so it is the first to fix.
   Links say nothing about the network.

5. **Cryptography built into a program has no links to follow.** BoringSSL
   in Chrome or Electron apps, Go programs and rustls are part of the
   program itself. The only extra thing that can be said about them is
   whether they are running.

6. **It costs almost nothing.** Reading the running programs takes a
   fraction of a second. Nearly all of a host scan's time goes on the disk
   search.

The running check gives the evidence and the priority. The link check fills
the gap for programs that were not running at the moment of the scan: a
stopped service, a nightly job or a tool someone runs by hand can start at
any time. That is why a library that is not running but is needed by an
installed program **counts as in use**.

### How the marks affect the answer

- The marks raise priority; they are not used to hide things. Every library
  found stays in the report.
- A library marked **not seen** stops counting towards the readiness answer
  only when the scan could see every program (it was run as root or
  administrator) **and** something else for the same protocol is in use.
- "not running; no program found needs it" is shown only after a search of
  the whole disk, as a partial search could have missed the program.
- Parts that are settings rather than files (the SSH server's settings,
  .NET Framework) are always counted, and so are libraries in containers, as
  programs inside containers are not looked at.

The link check does not see programs that load a library by name, programs
with everything built in, `LD_LIBRARY_PATH`, or Windows side-by-side
assemblies. Those are the cases the running check exists to cover.

---

## Connecting to the listening services

`clavesight host -probe-services` connects to the machine's own services
with the network scanner. Asking a service is the one way to learn what it
accepts that needs no knowledge of its configuration files: it covers
services built on Java, GnuTLS or NSS and ones Clavesight has never heard of,
with their defaults already applied.

The addresses come from the running-programs check: a port open on every
address is reached on the loopback address. Only well-known ports and
programs are connected to, as probes sent to an unknown program could upset
it.

A web server may answer differently by host name. For nginx, Apache, Caddy, HAProxy, Traefik and Envoy,
`serviceconf.WebHosts` reads the names each TLS port answers to, from the
server blocks and virtual hosts (the configuration reader tells each setting
which block it is in), and the probe connects once more for each name. 

The names in the certificates the running services use are added for those
services' ports, which covers proxies whose configuration is not read. On
Windows the host name of each HTTP.sys SNI binding is added too. 

A Java program's command line says whether it is Tomcat, Jetty or WildFly (only the
name and home folder are kept), and (on Windows too, through the process's command line, or the service wrapper's settings for Tomcat) Tomcat's server.xml gives its TLS ports and
site names. The settings of Jetty (`start.d`), Tomcat (`server.xml`), WildFly (`standalone.xml`), Spring Boot and Quarkus (`application.properties`; for Keycloak, which runs on Quarkus, also `keycloak.conf`) give the keystore and the password for
it, which opens that keystore for the names in it (the one place a password is
used, and never kept). 

A running container's services are connected to at its own network address (found from
its routing table), with its names read from its own files. The
first answer stays in the service's `tls`; an answer that differs is added to
its `sites`, and the readiness parts, table rows and CBOM entries treat each
site as a service of its own. A results file without `sites` reads as before.

A service without post-quantum key exchange is compared with the TLS
libraries its programs have loaded, so that a poor setting is not mistaken
for software that cannot do better. The report stores what each service
accepted, and the readiness answer is worked out from that when a results
file is read.

---

## Services' TLS settings

The host scan also reads the TLS settings of nginx, Apache, PostgreSQL,
MariaDB, MySQL, Postfix, Dovecot, HAProxy, Exim, ProFTPD, vsftpd and
OpenLDAP from their configuration files. Only what rules post-quantum key
exchange out changes an answer. For most of them that takes a setting, as
their default is to use the TLS library's lists. PostgreSQL and MySQL have
defaults of their own that rule it out, so for them the server's version is
read too, from the data folder. The same goes for Postfix before 3.10, whose version
is a string in its own library: nothing else on disk records it. The
settings are saved as written and judged when a report is made, so better
rules reach saved results. Connecting and reading complete each other: the
first shows what a running service does, the second names the line to change
and covers a service that is stopped.

---

## Results, history and the CBOM

- **Results file:** every scan adds each report as one JSON line to
  `clavesight.jsonl` (or the file `-save` names), and prints only a summary
  unless `-report` asks for the full report. Network scans, client reports and host scans from many machines can
  share one file, so it becomes a history of the environment.
- **Machines and sites:** reports are told apart by machine and by
  `-site`, so private addresses reused in different networks do not get
  mixed up.
- **Readiness report:** `-from results.jsonl` takes the newest result for
  each server, client and machine, and lists what is not ready first.
- **CBOM:** a CycloneDX Cryptography Bill of Materials, for one report or
  (with `-from`) for the whole environment. It lists all the cryptography
  found, not only what matters for post-quantum, and links server
  certificate chains to the roots that machines trust. It holds facts
  only, with no policy classifications or readiness answers (see
  [Facts, policy and readiness](#facts-policy-and-readiness)). In an
  environment CBOM, anything found on several machines (an algorithm, a
  root certificate) is listed once and linked to each of them.

---

## What Clavesight does not do

- It does not look for known vulnerabilities (CVEs). Tools such as Syft,
  Trivy and Grype do that; packages are recorded with package URLs (purls)
  so those tools can use them.
- It does not log in, guess passwords, or read private keys.
- It does not run the programs it finds, or start or stop services.
- It does not read users' own SSH settings, users' certificate stores on
  Windows, or browsers' own certificate databases.
- It does not log in to other machines to scan them: run it on each one.

---

## How Clavesight is tested

- **Tests:** `go test ./...` runs every test. The network tests start
  their own small servers and clients on the computer's own loopback
  address, and the host-scan tests build sample machines in temporary
  folders, so no network, test machine or other outside service is
  needed. Real products are tried by hand; the results are in
  [TESTED.md](TESTED.md).
- **The pages in `docs/`** are tested too: each needs its title, introduction,
  contents list and "Next", stays within a length limit, and has no broken
  links (`internal/doccheck`).
- **Fuzz tests:** everything Clavesight reads comes from somewhere it does
  not control: a server's or a client's messages, files on a scanned
  machine (where any user may have written them), and results files that
  people keep and edit. Each reader has a fuzz test (the `Fuzz...`
  functions in the `fuzz_test.go` files), which feeds it random changes of
  real messages or files, to find input that makes it crash, hang or use
  too much memory. `go test ./...` runs each one only on its starting
  inputs, which takes milliseconds. To search for new problems, run one
  at a time for as long as you like, for example:

  ```sh
  go test ./internal/scan/protocols/tlsscan -run '^$' -fuzz '^FuzzServerReply$' -fuzztime 10m
  ```

  An input that causes a problem is saved in the package's
  `testdata/fuzz` folder. Keep it there once the problem is fixed: from
  then on `go test ./...` tries it every time.

---

## Next

- [The results file's records](SCHEMA.md): what a saved record holds.
- [What has been tested](TESTED.md): the real products tried.
- [User guide](README.md): how to run Clavesight.
