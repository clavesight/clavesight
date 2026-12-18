# Host scan: certificates and keys

The certificates, keys and trusted certificate authorities that
`clavesight host` reports.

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
certificate Clavesight never opens the private key file: it only checks that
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
  password is listed as not read: Clavesight never guesses a password (the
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
  bytes pass through its file cache in any case; Clavesight only asks for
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

The keys are OpenPGP keys, read by Clavesight itself: each key's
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
  an RSA key of its size like any other; a key of a type Clavesight does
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
  so a policy can refuse P-256 roots; a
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

## Next

- - [Scan this machine](HOST.md): run the scan and read the summary.
- [VPN and disks](HOST-VPN-DISK.md): tunnels, disk encryption and the TPM.
