# How a host scan works

A network scan sees only what a service shows on the network.
`clavesight host` runs **on** the machine and looks at the software
itself: which cryptographic libraries and runtimes are installed, what each
can do, which programs use them, and how the system is set up. It works on
Linux, FreeBSD and Windows, and partly on macOS. It never logs in to
another machine; to cover many machines, run it on each with the same
results file.

This page explains how it reads each part. It is part of
[How Clavesight works](INTERNALS.md), which covers the ideas behind every scan.

---

## Contents

1. [Library files](#library-files)
2. [The disk search](#the-disk-search)
3. [Packages](#packages)
4. [System settings](#system-settings)
5. [Certificates and trust stores](#certificates-and-trust-stores)
6. [Private key files](#private-key-files)
7. [Containers](#containers)
8. [Disk encryption and the TPM](#disk-encryption-and-the-tpm)
9. [Running without root](#running-without-root)
10. [Next](#next)

---

## Library files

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

---

## The disk search

Software often brings its own cryptography, and a machine whose system
libraries are ready can still run a bundled copy that is not. That is why all local
disks are searched, always. Caches are left out unless
`--include-caches` is given, as they hold downloads rather than installed
software. Snapshots, pseudo, network and removable file systems are left out, and so
is anything `--skip-path` names. Symbolic links are not followed. The search
finds:

- **bundled copies** of the libraries above, under any system's file names;
- **OpenSSL built into programs**, such as Node.js and Python's
  `cryptography` package, found by the build text OpenSSL leaves inside.
  **LibreSSL** is found the same way, and **AWS-LC** by its version text and
  the name of a TLS cipher suite;
- **BoringSSL** in Chromium, Chrome and Electron apps, **rustls** in Rust
  programs, and **wolfSSL** and **Mbed TLS**, found by text their code
  leaves in the program (source paths, cipher suite names). For rustls,
  ML-KEM depends on which crypto provider it was built with;
- **Erlang's own TLS**, which RabbitMQ and CouchDB use, by the file that describes
  it (`ssl.app`). It has ML-KEM only if Erlang was built with OpenSSL 3.5 or later,
  which the names in Erlang's `crypto` library show. Erlang's SSH is listed but not
  judged, as it comes with every Erlang and few programs use it;
- **SSH libraries** for Python (Paramiko, AsyncSSH), Node.js (ssh2), Ruby (Net::SSH), PHP
  (phpseclib), .NET (SSH.NET) and Java (JSch, SSHJ, Apache MINA SSHD), by a file of their own. Python's take ML-KEM from the
  package `cryptography`, whose version and OpenSSL are read too. ssh2 and Net::SSH take it
  from what runs them, so new versions are *Unknown*;
- **Go programs**, from the build information every Go program carries: the
  Go version, whether it uses TLS, and any settings that undo Go's
  post-quantum defaults, and the `GODEBUG` setting in the
  environment of a running copy, which replaces them (only that setting is
  kept, and only for Go programs; on Windows it is read from the process's
  memory). Where a running copy's setting may have
  been missed (no root or administrator rights, a container, a process
  that refuses), the readiness reason
  says so. Two FIPS modes leave ML-KEM out. A program that Red Hat's Go 1.24 to
  1.26 built to use OpenSSL has none on a machine in FIPS mode; the package that
  calls OpenSSL shows in its function names. `GOLANG_FIPS` in the environment of a
  running copy comes first: `1` switches that mode on, anything else off. Go's own FIPS mode (`GODEBUG`
  `fips140=on`, or a build with `GOFIPS140`) has none in Go 1.24;
- **Other settings a running program was started with:** Java's
  `-Djdk.tls.namedGroups`, `-Djdk.tls.client.protocols`,
  `-Djdk.tls.server.protocols` (a list without TLS 1.3 means no ML-KEM) and
  `-Djava.security.properties` (on the command line or in `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS` and `_JAVA_OPTIONS`),
  and `OPENSSL_CONF`. On Red Hat's older Java the crypto policy still wins
  over the program's own security file. Only these are kept. They can make an answer worse,
  never better. Node.js's are read from `NODE_OPTIONS` and its command line. An `OPENSSL_CONF` file is judged by the key exchange groups
  and highest TLS version it sets for every connection, in the file itself or in
  one it includes. `OPENSSL_CONF_INCLUDE` says where short names start. Both are read from an image's configuration,
  and nothing else. A `GNUTLS_SYSTEM_PRIORITY_FILE` file, and `/etc/gnutls/config`, are judged
  by the default they give to programs that choose nothing themselves, and by what they
  switch off for all. Traefik's `--configFile`, and its
  `--providers.file.directory` and `--providers.file.filename` or their variables,
  say where its TLS options are. The names of settings files are read from the command
  lines of nginx, HAProxy, Envoy, Caddy, Redis and Valkey; in a container, such a file
  takes the place of the usual one. Caddy's `--resume` uses its saved JSON. Redis and Valkey write over their command line, so
  theirs comes from the systemd unit or container. All are read in
  containers too, where a file's name, and any link it leads to, is the container's;
- **Java installations** and **cryptography libraries inside Java archives**
  (Bouncy Castle and others, including archives inside archives, with a limit
  on how much is unpacked from each archive on disk). Bouncy
  Castle's TLS part counts as a TLS stack: two of its class files say
  whether it offers `X25519MLKEM768`, and whether first;
- **SSH programs** with their own cryptography, such as PuTTY and Dropbear;
- **.NET programs** whose target framework or settings keep them below
  TLS 1.3.

Every program and library found is also read for the libraries it links
(see [What is in use](INTERNALS-SERVICES.md#what-is-in-use-and-why-two-checks-are-made)).

A file outside the system's library folders is taken to use a copy of a library
that lies beside it. Applications such as Firefox bring their own and load them
in ways the files do not record.

**Libraries whose TLS nothing uses.** After the linking analysis, a copy of
Botan that programs need is checked for what they take from it: a symbol in
the namespace `Botan::TLS`. Mbed TLS keeps TLS in a second library, so the
check is whether anything needs `libmbedtls`. A copy shown to be unused for
TLS is marked `tls_unused` and takes no part in the answers. Nothing is shown
where the search was partial, no program was found, or a program's symbols
could not be read (Windows files, for Botan). A program that loads the library
while it runs is not seen.

---

## Packages

The machine's own package manager (`rpm`, `dpkg-query`, `apk` or `pkg`) is
asked which package owns each file found, and which cryptography packages
are installed. On Windows, the registry's list of installed programs is
used. Only pacman's records (Arch Linux) are read directly. Both versions are kept: the
**upstream version** in the file says what the library can do, and the
**package version** identifies the build. Distributions such as Red Hat
backport fixes without changing the upstream version, and security
advisories and FIPS validations refer to package builds.

A host scan often runs as root, so the program is run only from `/usr/bin`,
`/bin`, `/usr/sbin` or `/sbin`, never from `/usr/local`, where an ordinary
account can write on some systems. FreeBSD's `pkg`, which is installed there,
is run by its one fixed path. None is run on macOS.

---

## System settings

Settings often say more than versions do.

- **FIPS mode**, and **Red Hat's crypto policy**: its name, and the groups,
  signature schemes and SSH algorithms it gives each library. Kerberos's encryption types
  come from the policy or from `krb5.conf`, whichever comes first.
- **`openssl.cnf`**: which providers are switched on, whether the crypto
  policy is brought in, and any TLS settings for every connection. The files and
  folders it includes are read the way OpenSSL reads them, as though their text
  stood in place of the line, so a later setting replaces an earlier one. An included
  name that is not a full path depends on where a program is started: it is
  not followed, and the report says so.
- **The OpenSSH server and client:** the version from the program file, and
  `sshd_config` / `ssh_config` read the way OpenSSH reads them (first value
  wins, `Include` followed, `Match` ends the server's global settings, and the
  client's `Match final` comes last). Host keys,
  host certificates and trusted certificate authorities are read too. A running
  `sshd` that was told of another file (`-f`) is a server of its own; what that file
  includes and the default host keys are still in the usual folder. Settings from its
  command line (`-o`) come before the file's.
  Microsoft's OpenSSH build is judged by its own rules, as its version
  numbers do not match upstream's.
- **Windows SChannel and CNG:** protocols, cipher suites, groups, signature
  schemes and minimum key sizes, with Windows' defaults where nothing is
  set; and the .NET Framework settings that decide its TLS versions.
- **Java:** each `java.security` file, read the way Java reads it, and Java's
  own TLS code searched for the ML-KEM group (vendors backport it to
  versions that would otherwise lack it) and for the list of groups it offers
  by default. The code is read, never run.
- **VPN software and settings** for strongSwan, Libreswan, WireGuard, and (by version) Tailscale and NetBird on
  Linux and FreeBSD. A VPN that only connects out is invisible to a network
  scan. The software is judged by its version (ML-KEM from strongSwan 6.0 and
  Libreswan 5.4). For IPsec, "ready" means the first proposal asks for ML-KEM. WireGuard
  always uses X25519, so it is ready only when every peer has a preshared
  key.

---

## Certificates and trust stores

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

---

## Private key files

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

---

## Containers

Container images and stopped containers are searched as files, and named
by reading the container tools' own records (Docker, Podman, Incus,
containerd and so on). A path inside a container is followed the way the
container would see it, never out to the host. An image is a pile of layers, and
a file in one counts only if no layer above it deletes or replaces the file or a
folder it is in; a folder that two layers have is merged. What a container has written
itself is one more layer, on top of its image's, and the container tools' records say
which those are. A stopped container's settings are therefore read as it would see them.
That includes the files Docker or Podman mount into it, which are listed in the file they
start it from. Only the list of mounts and the name are taken from that file, as it can
also hold passwords. For running containers, the
services' certificates are read through the container's own view of its
files. Nothing in a container is run.

Each OpenSSL says where its `openssl.cnf` is. For an image, that name is looked up
through all its layers, so the file read is the one a container would get. For a
running container it is looked up in the container's own view, which also finds a
file mounted over the image's. The files it includes are read in the same view. The
report names the file that has the setting, as an image can add one to a folder that the
`openssl.cnf` of the image below it includes. If the name is
a link, the report gives the file it leads to: the image can hold the link, while the
file is mounted into one container.

An image can also hold a settings file that its OpenSSL no longer reads, because the image
replaced or deleted the link that led to it. Such a file does not count in that image's
answer. It still counts for the image it came from, and wherever Clavesight could not
read everything needed to be sure.

A **crypto policy** in an image or a container is found the same way, and applies to the
distribution's own OpenSSL, GnuTLS, NSS and libssh there: to OpenSSL only if its
`openssl.cnf` includes the policy. One library file can be in several images. If their
policies all say the same, that is the library's answer. If they differ, each image's
answer goes by its own policy; for the machine as a whole the library stays ready, and
the policy that rules ML-KEM out counts by itself. In FIPS mode Podman mounts the FIPS settings over a
container's own, but leaves the file that names the policy, so the name is then
taken from the file that says which policy was asked for.

**GnuTLS's settings file** (`/etc/gnutls/config`) is read in each image, and in each container
that changed it or has another mounted over it. GnuTLS offers ML-KEM only when asked, so an
image without the file is not ready. Where images that share a copy differ, the copy counts as
not ready for the machine, and each image has its own answer. A container whose file takes away
what its image's asks for counts by itself. One that deleted its image's file is not
noticed.

**Trust stores** are the system's list in each image, and in each container that changed it
or has another mounted over it. In a container, a root that neither an image nor the
machine has from its distribution was added there. In an image it may be a later
version's, so only the folder for added roots counts.

**OpenSSH** in an image is found by the disk search, as the programs `sshd` and `ssh`.
Its key exchange, ciphers and MACs are read from the files that a container made from the image would
see, the crypto policy's among them. Where images share the program and set it up
differently, the program has the worst of their answers. A running `sshd` is listed by
itself if the file that sets its key exchange is not an image's.

A program running in a container has another path there from the one it was found
at. Clavesight takes the two for one file if the name inside the container, the
inode number, the size and the time of the last change are all the same: overlayfs, which
stacks the layers, changes only the device number. A container's program of the same name that does not match leaves a note that
its settings were not checked.

---

## Disk encryption and the TPM

- **Disk encryption** (LUKS, BitLocker, GELI, ZFS): the question is
  whether a volume can be unlocked with public-key cryptography, which a
  quantum computer could break. Tang servers, PKCS #11 tokens, certificates
  and a TPM 1.2 do use it. Passphrases, recovery keys, FIDO2 and TPM 2.0
  sealing do not. The data itself is encrypted with a symmetric cipher.
- **The TPM** (security chip) is named, with its version and maker, by one
  fixed read-only question to the chip. No current chip has post-quantum
  algorithms, so this is for information only.

---

## Running without root

Missing rights are a finding, not a failure. What could not be read is
listed, and the report says when it was run without root or
administrator rights. Some answers are less complete without them; for
example, other users' programs cannot be seen as running.

---

## Next

- [How a host scan finds what is in use](INTERNALS-SERVICES.md): which of
  what is found matters.
- [Scan this machine](HOST.md): run the scan and read its report.
- [How Clavesight works](INTERNALS.md): the ideas behind every scan.
