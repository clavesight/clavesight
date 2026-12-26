# Host scan: certificates and keys

Certificates and keys prove who a machine, person or publisher is. This page explains what `clavesight host` finds, how it judges it, and what it does not look at, so you know which findings need your attention.

## Contents

- [Quick start](#quick-start)
- [What is found](#what-is-found)
- [Reading the results](#reading-the-results)
- [Machine certificates](#machine-certificates)
- [Certificate and key files](#certificate-and-key-files)
- [Trusted certificate authorities](#trusted-certificate-authorities)
- [Keys that protect updates and startup](#keys-that-protect-updates-and-startup)
- [Limits](#limits)
- [Reference](#reference)
- [Next](#next)

## Quick start

Run the scan, then make a web page of the report, using your machine's name:

```sh
clavesight host
clavesight report --name web01 --format html > web01.html
```

For a more thorough scan, [run it as administrator](HOST.md#run-it-as-administrator).

The summary at the top tells you where certificates stand:

```text
Certificates:               not post-quantum
```

That means the usual RSA and elliptic curve methods, called **classical**, which
a future quantum computer could break. Certificates are classical almost
everywhere today, so this answer says where things stand, not that something is wrong.

## What is found

| Report section | What it lists |
| --- | --- |
| Machine certificates | certificates this machine presents to others |
| Certificate files, private key files | every other one on the disks |
| Windows certificate stores | the other Windows stores |
| Trust stores | the certificate authorities the machine trusts |
| Package-signing keys | keys that can sign software you install |
| Secure Boot | keys that decide what may start the machine |
| Kernel module signing | keys that can sign Linux drivers |

**Private keys are never shown or saved.** For machine certificates, Clavesight
does not open the key file at all. For the list of key files, it reads only
enough to tell the kind of key, never the secret part.

## Reading the results

A certificate has a **key** and a **signature**, made by the authority that
issued it. They are judged separately, as they can differ: an RSA key can have
a post-quantum signature.

The certificates above it, up to the **root** (the authority you trust
directly), are judged too.

| Answer | Meaning |
| --- | --- |
| yes | the key, signature and every issuer's are post-quantum (ML-DSA or SLH-DSA, two standard post-quantum signature methods) |
| partly | some are |
| no | none are |
| unknown | a method is not recognised |

A root's signature on itself does not count. If an issuer cannot be found, the
chain is marked incomplete and the answer is at best "partly". An expired
certificate is listed and not judged.

This answer does not change the TLS, SSH or disk answers.

## Machine certificates

These are the ones others see: a web server's, Remote Desktop's or a client
certificate. Each shows:

- its subject, issuer, dates and uses;
- its key and signature;
- the services that use it, the settings file that names it, and whether each
  was running;
- where its private key is.

### Where they are found

| System | Looked in |
| --- | --- |
| Linux, FreeBSD | the usual certificate folders, Let's Encrypt, and files named in services' settings |
| Windows | the Personal, Web Hosting and Remote Desktop stores, for the machine and users whose profile is loaded |

Certificates of authorities are not listed here, as the trust stores cover
them. One is listed if its private key is kept next to it, because many
self-signed server certificates are marked as authorities.

A service that is set up but stopped shows as "not running". A settings file
that names a certificate or key file that does not exist is reported as a
problem.

### Where the private key is

| System | What you are told |
| --- | --- |
| Windows | none on this machine, software store, TPM (security chip), smart card or other |
| Linux, FreeBSD | whether a key file with a usual name sits next to the certificate |

### Containers and Kubernetes

As root on Linux, a whole-machine scan also reads the certificates of services
in **running** containers, as each container sees its own files.

Stopped containers and images are not read this way. The chain is followed through
the machine's trust store, not the container's.

On a Kubernetes node, the cluster's own certificates are read too. Those
written inside kubeconfig files are not.

## Certificate and key files

The disk search also lists certificates and private keys kept in files
anywhere, including home folders. Each is marked as a user's or the machine's.
These do not change the machine's certificate answer.

| Kind | Files read |
| --- | --- |
| Certificates | `.pem`, `.crt`, `.cer`, `.cert`, `.der`, up to 1 MB, and lists of them in `.p7b` and `.p7c` |
| Keystores | `.p12`, `.pfx`, `.jks`, `.jceks`, `.keystore`, `.truststore`; `.bcfks` is always encrypted |
| Private keys | `.key`, `.p8`, `.pk8`, `.ppk`, SSH `id_*`, and `.pem` or `.der` holding a key |

**Clavesight never guesses a password.** A keystore whose certificates are
encrypted is listed as not read. The one exception is a password found in a
[Java server's own settings](HOST-SERVICES.md), used for that server's
keystore.

A damaged certificate or keystore is listed as not read too, with the reason. If
only part of a file could be read, that part is listed as usual.

For a key you see its kind, its size or curve, and whether a password protects
it. For an encrypted PKCS #8 file, only that it is encrypted can be told. SSH
servers' host keys appear with [the SSH server](HOST-SSH.md).

### Left out

The report counts these under the table:

- files in test, example and documentation folders;
- files in language package folders, such as `node_modules`;
- files inside container images;
- lists of authorities (more than 20 certificates in a file);
- copies of certificates shown elsewhere, including authorities you have
  refused;
- on SUSE, root certificates that the system trusts for other uses than TLS,
  such as e-mail.

### Other Windows stores

On Windows, the report also covers every other machine store, such as
Intermediate Certification Authorities and Trusted Publishers. It includes
stores set by group policy or published in Active Directory, and each
service's own. Users' own stores are not read.

## Trusted certificate authorities

A **trust store** is the list of root authorities that software accepts. A
machine often has several, and they can disagree.

| Store | Where it comes from |
| --- | --- |
| The system's | the operating system, and any roots you added |
| OpenSSL's | each OpenSSL's default list |
| Java's | each Java's `cacerts` or `jssecacerts` |
| Application lists | files such as Python's `certifi` |
| Built into programs | Node.js, Chromium and Electron apps, some Go programs, RubyGems |

The text report has one table of the stores, then lists only what needs your
attention:

| Listed | Why |
| --- | --- |
| non-compliant roots | weak even today, such as RSA 1024 bits |
| locally added roots | your own authorities, and which stores have them |

The JSON report lists every root.

### Authorities that containers trust

A program in a container trusts the container's own list, whatever the machine's is. An
authority that you removed from the machine can still be trusted in an old image.

The table "In images and containers" shows how many roots each image and container trusts.
Those with the same list share a row. Expired roots are only counted. Authorities that somebody
added are listed with your machine's own:

| Added how | Where it is noticed |
| --- | --- |
| in the folder meant for it, such as `/usr/local/share/ca-certificates` | images and containers |
| written straight into the list | containers only |
| in a list mounted over the container's own | containers only |

On Linux, as root, Clavesight reads a running container's list as the container sees it.

Some programs carry a list of their own, and take no notice of the container's. These have a
row that names the program:

- Python's `certifi` package, and the copy inside `pip`
- Node.js
- a file with a usual name for such a list, such as `cacert.pem` or `roots.pem`

A Java's own list (`cacerts`) is in the first table, with the machine's.

### What to look for

These findings are the ones most worth a few minutes of your time:



- **Not in system store.** A Java or application list with roots the system
  lacks may be an old copy. It will not receive post-quantum roots when the
  system does.
- **Not in a Java list.** Java trusts only its own. A Java installed by hand or
  bundled with a program does not learn of your added root. Import it with
  `keytool`.
- **Added but not switched on.** A note says so if you have not run
  `update-ca-trust`, `update-ca-certificates` or `certctl rehash`.

Every public root today uses a classical key, which a quantum computer could
break, and only the CA can replace it.

- **The standard policy** accepts these keys for now, as there are no
  post-quantum roots to move to yet.
- **The strict policy** marks each one "non-compliant", with the reason that only
  the CA can replace the key, so you can tell it from a key you can change.

A machine trusts well over a hundred roots, so under the strict policy the
findings count the ones that come with the system in a single line. A root that
you or your organisation added has a line of its own, since that one you can
replace. Root certificates found in files, or in Windows certificate stores, are
counted in one finding each in the same way, and their tables list every one.

You can change any of this with a
[rule for root authorities](POLICIES.md#rules-for-one-use).

On Windows, the report also shows what each root is trusted for, any limits
Microsoft has set on it, and whether an administrator switched off its every
purpose. Refused roots are counted.

## Keys that protect updates and startup

Whoever holds one of these keys could run their own software on the machine,
and the keys last for years. They are among the first a quantum computer would
be used against.

Both built-in policies judge them in the same way, and say in the reason that
only the publisher can replace the key:

| Key | Verdict |
| --- | --- |
| post-quantum | compliant |
| RSA of 2048 bits or more, elliptic curves | non-compliant |
| smaller or older (RSA 1024, DSA) | non-compliant |

### Package-signing keys

| Package manager | Keys read |
| --- | --- |
| apt | those each repository names, and the global keyrings |
| rpm | imported keys, and key files the enabled repositories name |
| pkg (FreeBSD) | each enabled repository's trusted keys |
| apk (Alpine) | the files in `/etc/apk/keys` and `/lib/apk/keys` |
| pacman (Arch Linux) | the keys in its keyring that GnuPG marks as valid |
| Flatpak | each remote's keys, for programs of all users and of single ones |
| OSTree (Fedora Silverblue and similar) | each remote's keys |

Keys named by web address are not fetched, and signatures are not verified.
Expired and revoked keys are listed and not judged.

Every other key is classical, so Clavesight marks it "non-compliant", with the
reason that only the publisher can replace the key. The findings count them in
one line for each package manager, and the table lists each key.

FreeBSD's own repositories keep only a fingerprint of their key, so its kind
cannot be told.

Repositories whose packages are **accepted without a signature** are named above the
table:

| Package manager | Setting that turns the check off |
| --- | --- |
| apt | `trusted=yes` (`Trusted: yes` in a `.sources` file) |
| rpm | `gpgcheck=0`, unless `repo_gpgcheck=1` has the list of packages checked |
| pkg (FreeBSD) | no `signature_type`, or `none` |
| apk (Alpine) | `allow-untrusted` in `/etc/apk/config` |
| pacman (Arch Linux) | `SigLevel` with `Never` or `Optional` |
| Flatpak, OSTree | `gpg-verify=false` (added with `--no-gpg-verify`) |

If a repository's address holds a user name, a password or a key, the report leaves it out.

### Secure Boot

On Linux and Windows the report shows whether Secure Boot is on, off or in
setup mode (in which any program can add keys), and the keys the firmware
trusts.

A certificate past its end date still works in firmware, and is marked
"(passed)". **Microsoft's 2011 certificates passed their end dates in 2026.**
The report notes if you trust them without the 2023 replacements, as newly
signed boot software will not then start.

On Windows this needs administrator rights. On FreeBSD the keys are not read.

### Kernel module signing

On Linux, the report says whether drivers must be signed to load:

| Shown | Meaning |
| --- | --- |
| required | an unsigned driver is refused |
| checked, not required | it loads, and the kernel is marked "tainted" |
| not checked | no check is made |

As root, you also see the keys the kernel trusts. It does not give the size of
an RSA key, so such a key is judged as RSA alone.

## Limits

- **Private key locations on Linux and FreeBSD are a guess by name.** A key
  stored elsewhere is not linked to its certificate.
- **Issuers of certificate files are not looked for**, only those of machine
  certificates.
- **Users' own Windows stores** are not read.
- **A settings line with a variable in it**, such as `$host`, is skipped.
- **Parts of Apache's and ProFTPD's settings that are switched off** (`<IfDefine TLS>`) are
  left out. Clavesight looks for the name in the settings, and in the options that the
  distribution starts the server with (AlmaLinux, Red Hat, Debian and Ubuntu, and Apache on SUSE, with systemd). If it
  cannot tell, as in most containers, the part counts. It does not see a `-D` option that
  was typed by hand. Exim's `.ifdef` parts are treated the same, except that a name found
  nowhere in the settings counts as not defined.

  A part for a module (`<IfModule mod_ssl.c>`) is left out if the server does not have that
  module: no `LoadModule` line before the part loads it, and it is not built into the
  program. On SUSE, the modules are those in `/etc/sysconfig/apache2`. If Clavesight could not read all the settings or the program, the part counts.
- **A few very old Windows certificates** cannot be read, and are listed so.

## Reference

### Services whose settings are read for certificates

Clavesight reads the settings of nginx, Apache, Postfix, Dovecot, HAProxy, OpenVPN,
PostgreSQL, MariaDB, MySQL, Exim, OpenLDAP, Prosody, ejabberd, Cockpit, coturn, Mosquitto,
vsftpd, ProFTPD, Samba, Squid, stunnel, lighttpd, Redis, Valkey, MongoDB,
RabbitMQ, Caddy, Traefik and Envoy. For Caddy, that includes the certificates it gets by itself. A short name in the settings
of Caddy, Traefik or Envoy starts from the folder the program was started in, and is followed
only while the program runs. On Windows, it reads
those of Remote Desktop, IIS and other users of HTTP.sys.

Certificates that a machine or its users log in with are found too:

| Used for | Read from |
| --- | --- |
| 802.1X, to join a wired or wireless network | the connections of NetworkManager, and `/etc/wpa_supplicant/*.conf` |
| Kerberos logins with a certificate (PKINIT) | `krb5.conf` and the server's `kdc.conf` |

The report does not say whether the Kerberos client is running, as it is whoever logs in.
Certificates on smart cards, and those named by a folder, are not found.

### Folders

| What | Folders |
| --- | --- |
| Certificates | `/etc/pki/tls/certs`, `/etc/ssl/certs`, `/usr/local/etc/ssl` |
| Let's Encrypt | `/etc/letsencrypt/live`, `/usr/local/etc/letsencrypt/live` |
| Kubernetes | `/etc/kubernetes/pki`, `/var/lib/kubelet/pki`, k3s, RKE2 and MicroK8s |

### In JSON and the CBOM

The JSON names are `certificate_files`, `key_files`, `store_certificates`,
`software_signing_keys`, `secure_boot` and `kernel_keys`. See
[The CBOM](CBOM.md) for how a machine appears there.

## Next

- [Scan this machine](HOST.md): run the scan and read the summary.
- [VPN and disks](HOST-VPN-DISK.md): tunnels, disk encryption and the TPM.
- [Security policies](POLICIES.md): choose or write the standard to judge by.
