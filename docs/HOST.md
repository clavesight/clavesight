# Scanning this machine (`clavesight host`)

`clavesight host` reports on the machine it runs on. It makes no network
connections unless asked to with
[`-probe-services`](#connecting-to-the-services--probe-services). Run it on each machine to cover, from the USB stick or a
file share:

```sh
clavesight host                                   # summary; the result is saved to clavesight.jsonl
clavesight host -report text                      # the full report as text
clavesight host -report markdown                  # Markdown, for a ticket or wiki
clavesight host -report html > machine.html       # one web page
clavesight host -report json                      # JSON
clavesight host -report cbom                      # CBOM of this machine
clavesight host -save results.jsonl -site london  # save to another results file, labelled with a site
clavesight host -save none                        # save nothing
clavesight host -skip-path /srv/share,/data       # leave large data folders out of the search
clavesight host -include-caches                   # search caches too (left out by default)
clavesight host -search-path /opt,/srv              # search only these folders
clavesight host -probe-services                   # also connect to the listening services
```

## The report

Without `-report`, `clavesight host` prints only the two summary lines and
says where it saved the result. The report below is the full one, printed
with `-report text` (or `markdown`, `html`, `json` or `cbom`) and read back
later from the results file with `clavesight -from clavesight.jsonl -target
NAME -report text`, NAME being the machine's name.

The report starts like a server report: what was scanned, then the two
summary lines. Each section then starts with one sentence saying what it
covers. Unlike a server report, each finding is shown beside what it
judges rather than in a list of findings (see below). For a machine the
summary lines are its post-quantum readiness answers (described below).

### The two summary lines

**Harvest now, decrypt later** is *protected* when every TLS and SSH
stack found can use a post-quantum key exchange (and every VPN program can,
and every VPN connection requires one), *partly protected* when some can and *exposed* when none
can. The brackets name every protocol it looked at, TLS, SSH and VPN (IPsec and WireGuard), each with its
answer, or "none found" where the machine has none: `(TLS partly, SSH ready, VPN none found)`. **Post-quantum status** also looks at the machine's own
certificates: *PQC safe* (protected, and every certificate post-quantum
or none found), *PQC capable* (some post-quantum, classical still in
use) or *not yet*, with the reason in brackets. The answer for encrypted
disks is the first line of the disk encryption section.

### Where the disk search result is shown

**Disk search** comes straight after the summary lines, before the
findings: the folders searched and ignored, and what could not be read,
so you know what the rest of the report covers before reading it.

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
- the OpenSSH server by its settings (see below).

### What is in use

The scan also looks at the programs running at the time: which of those
libraries, Java installations and Go programs they have loaded, and which of
them accept connections or packets from other machines, on a TCP port or a
UDP one (an IPsec or WireGuard daemon, for example, receives on UDP). The
report lists them, and:

- **Listening.** A file used by a program that listens on a TCP port, or
  receives on a UDP port, other machines can reach is marked "listening", the
  strongest sign of use. Ports on `127.0.0.1` and `::1` do not count. UDP
  has no listening state, so a socket bound to a port and connected to
  nothing counts, except one in the range the system takes sending ports
  from (Linux's `ip_local_port_range`, 49152 and up on FreeBSD and Windows
  by default), which belongs to a client. The IN USE BY column says, for
  example, "charon; listening on UDP 500, 4500". Windows' own kernel (for
  HTTP.sys, which serves IIS) is looked at for TCP only.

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

### Containers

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

### Machine certificates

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

### Certificate and key files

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
  password is listed as not read: clavesight never guesses a password (the
  one exception, a password a server's own settings hold, is described under
  Java web servers). A file's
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

### Windows certificate stores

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

### Package-signing keys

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

### Secure Boot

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

### Kernel module signing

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

### TPM

**TPM.** On Linux, Windows and FreeBSD the report names the security chip: version,
maker, vendor string (the nearest thing to a model) and firmware. It is for
information and changes no answer; it is also in the readiness report
(`tpm` in CSV and JSON). On Linux, a TPM 2.0's maker and firmware need root.
FreeBSD needs root, and its `tpm` driver loaded (`kldload tpm`; it is not
loaded by default). Without it the report says that a TPM is attached but
could not be asked, if the machine's firmware lists one (as shown by
FreeBSD's `devinfo`).
clavesight only reads these properties; it does not list or use keys.

### Disk encryption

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

clavesight reads "unknown" for the first two because the answer depends on the
server and on the program. To make the connection safe whatever the server,
the program or its configuration must ask the library to guess ML-KEM first.

**GnuTLS offers ML-KEM only when a setting asks for it.** Its default
priorities in 3.8.8 to 3.8.14 name no ML-KEM group. Red Hat's and Fedora's
crypto policy adds them. Without a crypto policy, the system's GnuTLS is
therefore "no", to be fixed by a setting, even when the library was built
with ML-KEM; its own config file (`/etc/gnutls/config`) is not read. A
bundled copy, or one inside a container image, is "unknown", as its
settings cannot be told. A program can also name the groups itself.

### OpenSSH server and client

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
[`verdicts`](REPORTS.md#the-json-report-facts-and-verdicts) (the item is the kind of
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

### VPN software and settings

**VPN software and settings** (Linux and FreeBSD) give the machine a **VPN**
answer of its own, beside TLS and SSH. The answer is made of two kinds of
find, as TLS and SSH are: the **software** and the **settings**.

The software is strongSwan and Libreswan, found by their daemons or their
packages (a version comes from the package). Each is a part of its own,
judged by its version: it can do ML-KEM only from strongSwan 6.0 and
Libreswan 5.4 (5.4.2 for the fix of CVE-2026-115846), and Libreswan refuses
it in FIPS mode. A machine with an old strongSwan is therefore *not ready*
even before a connection is set up. Like a library, a copy that nothing runs does
not count when every running program was seen and another copy is in use.
WireGuard has no software to judge: it uses X25519 whatever its version.
OpenVPN and the mesh VPNs are not yet looked for on the machine.

The settings are what follows. A network scan sees a VPN only where it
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

### What it reports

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
  with ML-KEM, a build option of 5.8.0 and later: the draft Kyber of earlier
  releases does not count; both then read "unknown", see below), chiefly on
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
- **VPN software and settings** (Linux and FreeBSD): the strongSwan and
  Libreswan found and whether each can do ML-KEM, each strongSwan and
  Libreswan connection, with its IKE proposals and whether they require ML-KEM, and
  each WireGuard tunnel, with whether every peer has a pre-shared key (see
  "VPN software and settings" above);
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
  `certificate-authority-root` rules (see [Rules for one use](POLICIES.md#rules-for-one-use)),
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
  answer is "no", whatever the version. With it in Oracle's Java 25.0.5 or a
  later update of 25, the answer is "yes": 25.0.5.1 offers and accepts
  X25519MLKEM768 with no settings, and it is judged like Java 27. With it in
  any other Java older than 27, the answer is *unknown*, "backported; whether it is on by default is not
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

### Run it as administrator

**Run it as administrator (root).** Without those rights some files
cannot be read, and the report says so.

Its options are `-report` (`text`, `json`, `markdown`, `html` or `cbom`),
`-compact`, `-policy`, `-save`, `-site` and `-machine`, with the same
meaning as for the network scan,
plus `-search-path` and `-skip-path` (comma-separated folders) and
`-include-caches`.
`clavesight host -h` lists them.

## Services' TLS settings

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

## Connecting to the services (`-probe-services`)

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

**Web servers with several sites.** One port can serve many sites, each with
its own TLS settings, and the server picks one by the host name the client
sends. clavesight first connects as the machine's own name. For nginx,
Apache, Caddy, HAProxy, Traefik and Envoy it then reads the configuration,
finds the names each TLS port answers to (`server_name` in nginx, `ServerName`
and `ServerAlias` in Apache, the site addresses in a Caddyfile, in HAProxy the
names in `ssl_fc_sni` rules and in a `crt-list` file, in Traefik the
`Host()` and `HostSNI()` rules of its routers, and in Envoy the
`server_names` of its filter chains) and connects once for each, up to ten a
port. Traefik and Envoy are read from their YAML, TOML or JSON files without
working out which entry point or listener each name belongs to: every name is
tried on each of their ports, and one that a port does not serve gets the
default answer and is left out. A name whose answer is the same as
the first is left out. One that differs gets a row of its own, marked "for
*name*", and counts towards the machine's TLS answer like any other service.
The names in the certificates that a running service uses (the host names
the certificate lists) are tried on that service's ports too. This covers
proxies whose configuration clavesight does not read, as long as the certificate files are found. On Windows, the host
names of IIS and other HTTP.sys bindings that use SNI (the "Require Server
Name Indication" setting) are tried as well, even when the certificate is a
wildcard one that does not list them. A binding without SNI has one
certificate for its address and port whatever the name, so there is nothing
more to find.

Some servers turn away any name they have no site for, and give no answer to
a connection without a name that matches. When the first connection is
refused, clavesight takes the first of the names it knows that is answered as
the port's answer, and compares the others with it.

Names that cannot be sent are skipped: `_`, wildcards, regular expressions,
names made from variables or placeholders and IP addresses. The report lists
what was skipped.

**Services in containers.** On Linux, run as root, the services in running
containers are connected to as well, at the container's own network address
(Docker's bridge, Podman's network as root, a Kubernetes pod's address), and
their configuration files are read as the container sees them. A service in a
container is marked "in *container*" in the table, and its names are read from
its own files and certificates. The cause of a service that is not ready is
not worked out for one in a container, as the libraries and settings compared
are the machine's own. A container that cannot be reached from the machine
(Podman without root, for example) is listed as not checked.

**Java web servers.** A Java program is only "java" to the system, so
clavesight reads the command line of those that listen, to tell Tomcat, Jetty,
WildFly, Spring Boot, Quarkus, Elasticsearch and
OpenSearch, and keeps only the kind of server and its home folder (the
command line can hold passwords, and is not kept). A recognised server is
connected to on each of its ports, and shows as "java: Tomcat" in the table.
For Tomcat, `conf/server.xml` in its home folder gives the TLS connectors
and the `hostName` of each `SSLHostConfig`, tried as site names. Other Java
programs, such as Kafka or JMX, are not connected to. Spring Boot is told
from a `-jar` file's manifest (its launcher class), looked for as the program
sees it, so a jar in a container is found. On Windows the same is done for
`java.exe` (a jar named by a full path) and for Tomcat's service program
(`tomcat10.exe` and its relatives), whose home folder is read from the
service's settings or taken from where the program is. FreeBSD does the same through `procstat`, again with a full path for a jar. Only the settings of Tomcat, Jetty, WildFly,
Spring Boot and Quarkus are read: the others are connected to on their ports,
but their own settings are not compared yet. Jetty's base folder's
`start.ini` and `start.d/*.ini`, Tomcat's `server.xml`, WildFly's
`standalone.xml`, the `application.properties` or `application.yml` of a
Spring Boot or Quarkus program give the
TLS port, the keystore and the keystore's password (written plainly, or in
Jetty's `OBF:` form), and clavesight opens that one keystore with that one password to read
the names in its certificates, which it then tries as site names. A WildFly
password kept in a credential store, a vault or a `MASK-` string cannot be
read, and its keystore stays closed unless it is a JKS file, whose
certificates need no password. This is the only place clavesight uses a password: one
the administrator put in the server's own settings, for the keystore those
settings name, and never one it made up. The password is used in memory and
is not stored in the results, the report or the CBOM. Keycloak runs on Quarkus, so it is shown as Quarkus, and its
`conf/keycloak.conf` is read as well. A password in another
form (`CRYPT:`, `MD5:`), given as `${VARIABLE}` or kept elsewhere leaves the keystore closed. A Java server behind a proxy usually listens for plain
HTTP: that port is reported as not TLS. When a Java server is not ready for post-quantum cryptography, the
reason given is the Java installation's own (a version without ML-KEM in its
TLS code, or FIPS mode), and not the other libraries the program has loaded.

Not read: sites that Traefik gets from Docker labels or Kubernetes
resources, and that Envoy gets from a control plane; HAProxy rules that use
pattern files (`-f`); a Caddyfile for one site written without braces, a whole
site on one line, and Caddy's JSON configuration. Caddy obtains its
certificates by itself, so its Caddyfile is the one place its sites are
named. For a server on another machine, give the name with `-sni NAME`.

TLS versions and cipher suites are classified by the policy, and those that
do not comply are listed under the table. Certificates are judged in their
own section.

**What is connected to.** Only ports and programs clavesight knows to speak
TLS: web, mail, directory, database, file transfer and messaging services,
and Windows' RDP and HTTPS. Every other listening port is listed as not
checked.

MySQL and MariaDB block an address after 100 broken-off connections by
default, and two scans can be enough to reach that. They are therefore
connected to in full only where they run on this machine and listen on
loopback, which they never block. One bound to a single network address is
left alone, and so is port 3306 when anything else listens there, such as
Docker passing it on to a container.

On every other port, clavesight first connects once and listens for a greeting.
MySQL and MariaDB speak first, so a database behind a proxy, or on an
unexpected port, shows itself and the port is listed as not checked. That one
connection still counts against the address, but it is one rather than
dozens. A TLS service says nothing first, so clavesight waits up to two
seconds for each such port.

SSH is left to the SSH server's settings. Services that listen only on
`127.0.0.1` or `::1`, and UDP services, are not checked. Nor, in a running
container, is a port open to the container alone.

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

## The host scan in a CBOM

A saved host goes into the environment CBOM (`clavesight -from
results.jsonl -report cbom`) as a component of type `operating-system`, next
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
