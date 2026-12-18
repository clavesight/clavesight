# The CBOM

A CBOM (Cryptography Bill of Materials) is a standard list of the cryptography
you use, in the CycloneDX format. This page says how a machine appears in one.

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
[settings](HOST-SERVICES.md#services-tls-settings) were read is an `application` component of
its machine, such as `nginx`, with a `clavesight:tls-setting` property for
each setting: its value as written, or what the service does when it is not
set, and the file and line. With
[`-probe-services`](HOST-SERVICES.md#connecting-to-the-services--probe-services), what each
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

## Certificates and keys

| What | In the CBOM | Property of the machine |
| --- | --- | --- |
| Machine certificate | certificate, with its issuers | `clavesight:machine-certificate` |
| Certificate file | certificate | `clavesight:certificate-file` |
| Private key file | `private-key` (kind and size) | `clavesight:key-file` |
| Windows store | certificate | `clavesight:store-certificate` |
| Trusted root | certificate the machine depends on | `clavesight:trust-store`, `clavesight:trusted-root` |
| Package-signing and kernel keys | `public-key` | `clavesight:software-signing-key`, `clavesight:kernel-key` |
| Secure Boot | certificate | `clavesight:secure-boot-key` |

Other properties are `clavesight:secure-boot` and
`clavesight:kernel-module-signing`. Every trusted root is included, so that you
can find the machines that still trust an authority. This adds a few hundred KB
to a machine's CBOM; an environment CBOM lists each root once.

## Next

- [Scan this machine](HOST.md): run the scan and read the summary.
- [Reports and results](REPORTS.md): the other formats.
