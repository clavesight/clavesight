# Host scan: SSH

SSH is how most servers are managed. This page explains what `clavesight host` reads about the SSH server, the SSH client and the keys that can log in. The good news first: with a recent OpenSSH and its default settings, SSH is usually ready already.

## Contents

- [Quick start](#quick-start)
- [Reading the results](#reading-the-results)
- [The SSH server](#the-ssh-server)
- [Keys that can log in](#keys-that-can-log-in)
- [The SSH client](#the-ssh-client)
- [Images and containers](#images-and-containers)
- [Limits](#limits)
- [Next](#next)

## Quick start

```sh
clavesight host --full
```

Look for **Server settings** in the **SSH** section:

```text
/etc/ssh/sshd_config
  Program:            /usr/sbin/sshd (OpenSSH 10.0)
  KexAlgorithms:      not set: sshd's default list applies
```

`KexAlgorithms` is the list of key exchange methods: how two computers agree
their encryption keys. It decides whether SSH is ready.

## Reading the results

| Answer | Meaning |
| --- | --- |
| ready | post-quantum key exchange is offered |
| not ready | it is not |

With OpenSSH 9.0 or later the default list is post-quantum. Microsoft's build
for Windows has it only from 10.0, so the 9.5 in Windows Server 2025 does not.

### Settings on SUSE

From Leap 16, SUSE keeps the settings that come with OpenSSH in `/usr/etc/ssh`. If you have
a `sshd_config` or `ssh_config` of your own in `/etc/ssh`, OpenSSH reads that one instead, and
Clavesight does the same. The host keys are in `/etc/ssh` either way.

### A second server

Some machines run another `sshd` with a settings file of its own, often for their
administrators. Clavesight finds that file by the `-f` option of the running server,
and lists it as a server in its own right. Its host keys, if the file names none, and
the files it includes by a relative name come from the usual folder, `/etc/ssh`, as
they do for `sshd` itself.

The server has to be running, and Clavesight needs root to see it.

### Settings given when `sshd` starts

A running `sshd` can have been given settings on its command line, with `-o`, `-h` (a host
key), `-c` (a host certificate) or `-p` (a port). They win over `sshd_config`, and the
report says that they were set in "the command line".

### Does a key change the answer?

Keys never change the key exchange answer. They have their own, in the summary's
**Certificates and SSH keys** line. Each side answers only for what it provides:

| Keys | Post-quantum when |
| --- | --- |
| Host keys | the server has a post-quantum one and offers it. Classical ones may be there too |
| Login keys | the server accepts post-quantum ones. The keys that people have in `authorized_keys` do not count, as each person chooses their own. A server that [refuses every login key](#servers-that-refuse-every-login-key) has no such line |

The `standard` [policy](POLICIES.md) allows classical keys, so they do not stop a
machine being *Ready*. With `--policy strict` it is *Certificate not ready* until both
are post-quantum, which needs OpenSSH 10.6 or later. The row **Post-quantum keys**
says whether yours accepts them.

## The SSH server

### Settings

| Setting | Changes the key exchange answer? |
| --- | --- |
| `KexAlgorithms` | yes |
| `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `CASignatureAlgorithms`, `HostbasedAcceptedAlgorithms`, `RequiredRSASize` | no |
| `Ciphers`, `MACs` | no |

They are read as `sshd` reads them: included files, the first value wins, and
`+`, `-` and `^` change the default list. On RHEL 8 the crypto policy (the
system-wide list of what is allowed) is read too.

The report shows each setting and its file. A list that only removes names
from the default does not say what is left, so nothing is listed for it.

The server is judged by the policy rules `SSH-server-post-quantum` and
`SSH-server-no-post-quantum`, even when no setting names anything.

### Is the server in use?

| Row | Says |
| --- | --- |
| **Running** | whether the server was running during the scan, and the port it listens on |
| **Starts** | whether it starts by itself: with the machine, or when somebody connects |

Ubuntu and macOS can listen for SSH themselves, and start the server only when
somebody connects. The row then names the program that listens.

Every installed server counts towards the machine's answers, running or not, because
one command starts it. If nobody needs a server, remove it.

**Starts** is read from systemd, FreeBSD's `rc.conf`, macOS's list of services or
Windows' services. It is left out where that is not known.

### Dropbear

Dropbear is a small SSH server and client. You meet it on Alpine Linux, on routers, and
where a disk is unlocked over SSH while the machine starts.

Clavesight reads which key exchange methods each copy has from the program itself, and
lists it in the **Software** table. No setting can change them: to make an old copy
ready, upgrade it. Version 2022.83 has no post-quantum method, and 2026.95 has.

Its host keys, such as `/etc/dropbear/dropbear_rsa_host_key`, are listed under
**Private key files**.

### Which kinds of key are accepted

Four settings list the signature algorithms that OpenSSH accepts, and so the kinds of key:

| Setting | Decides |
| --- | --- |
| `HostKeyAlgorithms` | which keys prove who a server is |
| `PubkeyAcceptedAlgorithms` (`PubkeyAcceptedKeyTypes` before OpenSSH 8.5) | which keys people can log in with |
| `CASignatureAlgorithms` | which certificate authorities' signatures count |
| `HostbasedAcceptedAlgorithms` | which keys a whole machine can log in with, using its own host key |

OpenSSH 10.6 accepts post-quantum keys in the first three by default. A list written
for an older release leaves them out, and a person with such a key then cannot log in:

```text
PubkeyAcceptedAlgorithms:  ssh-ed25519,rsa-sha2-512
Post-quantum keys:         left out by `PubkeyAcceptedAlgorithms`: add `ssh-mldsa44-ed25519` to allow them
```

Login keys and authorities that a list leaves out are marked "not accepted". If a
`Match` block sets a list for some connections, the report says so and marks
none. The client's lists, in `ssh_config`, are read in the same way.

The report shows the last one only if `HostbasedAuthentication` is on. It is off by default, and
the list then has no effect.

#### RSA keys that are too short

`RequiredRSASize` sets the fewest bits an RSA key may have (OpenSSH 9.1 or later). Red
Hat's crypto policy sets it to 2048, or 3072 in `FUTURE`. With `RequiredRSASize 3072`:

- a server does not offer its own 2048-bit RSA host key, which the report marks "not offered"
- nobody can log in with a 2048-bit RSA key, which the report marks "not accepted"

The setting does not apply to the keys of certificate authorities. OpenSSH refuses keys under 1024 bits whatever it says.

#### Servers that refuse every login key

Nobody can log in with a key if `sshd_config` has either of these:

- `PubkeyAuthentication no`
- `AuthenticationMethods` with no `publickey` in it, such as `AuthenticationMethods password`

The report says so, and login keys then have no part in the machine's answer, as there is no key to judge. The
server's key exchange and host keys still count, because every connection uses them.

Keys in `authorized_keys` are still listed and judged, marked "not accepted", because
they would work again if the setting were changed.

Login keys count as usual if a `Match` block may allow them for some connections, or if
some of the settings could not be read.

### Host keys and authorities

| Shown | From |
| --- | --- |
| host keys, with type, size and fingerprint | `HostKey`, or the default files (public halves) |
| host certificates, with names and dates | `HostCertificate` |
| authorities whose user certificates are accepted | `TrustedUserCAKeys` |

Each of these has a heading of its own under **Server settings**: **Host keys**,
**Host certificates**, **Trusted user certificate authorities** and **Keys that
can log in**. If the machine has more than one `sshd`, each heading names its
configuration file.

A key that `HostKeyAlgorithms` cannot use is marked "not offered".

OpenSSH's post-quantum key type, `ssh-mldsa44-ed25519`, is read in host
keys, certificates, `authorized_keys` and the settings above. It pairs
ML-DSA-44 with Ed25519, and the ML-DSA half decides the answer, so the policy
calls it compliant, with a note that ML-DSA-44 is the smallest of the three
ML-DSA sizes. Authority
keys are judged like root certificates: whoever holds one can sign a
certificate that lets someone in.

## Keys that can log in

Clavesight reads every user's `authorized_keys` files, as `sshd` would, and on
Windows the administrators' shared file. On a Mac, it looks in the home folders
in `/Users` as well. It counts the keys by kind, with how many users have each
and the policy's verdict:

```text
KEY            KEYS  USERS  POLICY COMPLIANCE
ECDSA P-384    3     3      non-compliant (ECDSA, P-384: quantum-vulnerable)
RSA 1024 bits  2     1      non-compliant (quantum-vulnerable; RSA key too small)
Ed25519        1     1      non-compliant (Ed25519: quantum-vulnerable)
```

It then lists the **poor** keys by user, file and line: those the policy
rejects for a reason other than being quantum-vulnerable, such as RSA 1024
bits or DSA. Lines that trust a certificate authority are always listed.

Reading other users' files needs root. Without it, the report says how many it
could not read.

**The results file names every user who has a key**, not only those with poor
ones, so that it can be judged again with another policy. Key comments, often
e-mail addresses, are not kept. An `AuthorizedKeysCommand` is named and never
run.

## The SSH client

This is the machine's own `ssh` program: on Windows, Microsoft's and Git for
Windows'. It is judged like the server, from `ssh_config`, with the rules
`SSH-client-post-quantum` and `SSH-client-no-post-quantum`.

| In `ssh_config` | Counts towards the answer? |
| --- | --- |
| outside any block, or under `Host *` | yes |
| `Match all`, or conditions always true | yes |
| `Match final all`, where RHEL puts its crypto policy | only if nothing in the rows above sets it, as OpenSSH reads it last |
| `Host` blocks for particular servers, and files included inside one | no: listed as "Only for some hosts", unless an earlier setting for every host makes them useless |
| `Match canonical` | no: it applies only when host names are made canonical |
| `Match exec` | no: the command is not run |

The report also lists certificate authorities that the machine-wide
`ssh_known_hosts` files trust, or the files that `GlobalKnownHostsFile` names instead, for all hosts or some.

## Images and containers

Clavesight also finds `sshd` and `ssh` inside container images. It reads
`KexAlgorithms`, `Ciphers` and `MACs` there as OpenSSH in a container would, with the files it
includes. In an image of the Red Hat family, that is the image's own crypto policy.
AlmaLinux 9's image has a new enough OpenSSH, for example, but its `DEFAULT` policy allows
no post-quantum key exchange, and the answer is "not ready".

- **Images can share a program and set it up differently.** The program is then as
  ready as the worst of them, and the reason says "in 1 of the 2 images that have it".
  Each image still gets its own answer.
- **A container that sets OpenSSH up differently from its image** is listed by name,
  whether it is running or stopped.
- **A running container's `sshd` is read as the container sees it** (Linux, as root),
  which includes files mounted there.
- **Ciphers and MACs never change whether SSH is ready.** Weak ones that a settings file allows
  are listed under "Other non-compliant findings".
- **Keys and settings for particular hosts** are left out.

## Limits

- **A settings file mounted into a stopped container** is seen for Docker and Podman
  only, and for Podman once the container has been started.
- **Options given when `sshd` starts**, such as `-o`, are read from a running server only,
  as root. If two servers share a settings file and were given different options, those
  options are not counted, and a note says so.
- **RHEL lets only root read `sshd_config`.** Without it, the answer comes from
  the crypto policy or the version, and says "sshd_config not read".
- **Users' own `~/.ssh/config` and `known_hosts` files** are not read.
- **A copy of `ssh.exe` installed for one user** is judged by version alone.
- **A Dropbear inside the start-up image** (initramfs) is not seen.
- **Keys are not checked by connecting.** To see what a server offers others,
  [scan it over the network](SERVERS.md).

## Next

- [Scan this machine](HOST.md): run the scan and read the summary.
- [Certificates and keys](HOST-CERTIFICATES.md): key files on the disks.
