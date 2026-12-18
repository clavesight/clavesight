# Host scan: SSH

What `clavesight host` reads from the SSH server and client on a machine,
including the keys that can log in.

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

## Next

- - [Scan this machine](HOST.md): run the scan and read the summary.
- [Services](HOST-SERVICES.md): the other services on the machine.
