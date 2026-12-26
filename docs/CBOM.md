# The CBOM

A CBOM (Cryptography Bill of Materials) is a list of the cryptography you use,
in a standard format called CycloneDX. Inventory and compliance tools can read
it. This page shows what Clavesight puts in one, so you know what your inventory tool will receive.

## Contents

- [Quick start](#quick-start)
- [One CBOM for everything](#one-cbom-for-everything)
- [Servers and clients](#servers-and-clients)
- [Machines](#machines)
- [Certificates and keys](#certificates-and-keys)
- [Reading the results](#reading-the-results)
- [Limits](#limits)
- [Next](#next)

## Quick start

Add `--format cbom` to a scan:

```sh
clavesight example.com 443 --format cbom > example.cbom.json
```

The file is JSON. Each algorithm, certificate, key and protocol is a
"component". This is one algorithm, shortened:

```json
{
  "type": "cryptographic-asset",
  "name": "X25519MLKEM768",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": {
      "primitive": "kem",
      "nistQuantumSecurityLevel": 3,
      "classicalSecurityLevel": 192
    }
  }
}
```

Clavesight writes CycloneDX 1.7. Add `--compact` for JSON on one line.

## One CBOM for everything

Every scan is saved to a [results file](REPORTS.md#the-results-file). Build one
CBOM from all of it:

```sh
clavesight report --format cbom > environment.cbom.json
```

It uses the **newest** result for each server, client and machine. Older ones
stay in the file as history.

| In the CBOM | What happens |
| --- | --- |
| Servers and clients | each is a component |
| Algorithms and certificates | listed once, however many use them |
| Dependencies | link each server to its protocols and algorithms, and each certificate to its issuer |
| Failed scans | targets whose latest scan failed are listed, so you see the gaps |
| Which machine a server runs on | a `clavesight:runs-on` property, [where it can be told](REPORTS.md#which-machine-a-server-runs-on) |
| Counts | the file's metadata says how many servers were linked to a machine, such as `2 of 5` |
| Software on several machines | listed once if it is the same everywhere. A copy that differs, such as OpenSSL built without ML-KEM, is a component of its own, named after its machine |
| Private keys, Java settings and service settings | always each machine's own, even at the same path |

To build the CBOM of one [site](REPORTS.md#machines-and-sites) (network) only:

```sh
clavesight report results.jsonl --site london --format cbom > london.cbom.json
```

### Private certificate authorities

A server's certificate chain often stops short of its root, the certificate at
the top that everything else is trusted through. This is usual with a company's
own authority. If your host scans found that root, the CBOM links the server's
certificate to it, and links each machine to the roots it shares with scanned
servers.

The match is by issuer name and key identifier. The signature is not checked,
and a property says so. A match means a machine would trust the server, not
that it connects to it.

## Servers and clients

Each protocol version a server accepts is a protocol component. It points at
the algorithms it uses.

A TLS cipher suite also points at its parts, so you can ask "which servers
still use 3DES?":

| Part | Example |
| --- | --- |
| cipher | AES-128-GCM |
| integrity check (MAC) | HMAC-SHA-1 |
| key derivation | HKDF-SHA-256; TLS-PRF-MD5-SHA-1 in TLS 1.0 and 1.1 |
| key exchange | RSA key transport, when the suite uses it |

Its `tlsGroups` and `tlsSignatureSchemes` name the key exchange groups and signature schemes that
can go with it.

### Connection features

For a TLS server, the [connection features](REPORTS.md#connection-features) are
properties of the protocol component they were tested with, such as
`clavesight:extended-master-secret`, with `yes` or `no`. For a client in
listening mode, they say what it asked for: `offered` or `not offered`.

## Machines

A machine from `clavesight host` is a component of type `operating-system`. It
is kept once, by its machine ID and site, so a new scan replaces the old one.

| Found on the machine | In the CBOM |
| --- | --- |
| Library | `library`, with its package URL (`purl`, a standard package name), so one package on many machines is one component |
| Crypto policy (Linux's system-wide setting) | TLS and SSH protocol components |
| Crypto policy of a container image or container | TLS protocol components for what OpenSSL may use there, shared by images with the same policy; a machine property for each image |
| Java installation | `framework`, with its settings and checks as properties |
| Go program | `application` |
| Library inside a Java archive | `library`, with its Maven package URL when known |
| Windows TLS (SChannel) | protocol components for each version, with the usable cipher suites |
| Windows cryptography files | `library`; the CNG algorithm list is a property of `bcryptprimitives.dll` |
| Installed Windows program with its own cryptography | `application` |
| Library that programs need | `clavesight:linked-by`, with the number and the first ten (JSON lists all). In a CBOM of everything, one for each machine, starting with its name |

The crypto policy and SChannel point at the same algorithm components as a
network scan. You can compare what a machine allows with what its servers
offer.

### Services

| What | In the CBOM |
| --- | --- |
| A service whose [settings](HOST-SERVICES.md#services-tls-settings) were read | `application`, such as `nginx`, with a `clavesight:tls-setting` property for each setting, its file and line |
| What a service accepted, with [`--probe-services`](HOST-SERVICES.md#connect-to-the-services) | TLS protocol components, named by program and port: `TLS 1.3 (nginx on port 443)` |
| A port that was not checked | `clavesight:listening-port-not-checked`, with the reason, so it is not mistaken for an empty port |

### SSH keys that can log in

| Property of the SSH server | What it holds |
| --- | --- |
| `clavesight:ssh-authorized-keys` | how many keys, for how many users, of which kinds |
| `clavesight:ssh-poor-authorized-keys` | each weak key: user, kind, how many and the file |
| `clavesight:ssh-authorized-authority` | each certificate authority trusted to let users in |

### VPNs

An IPsec connection is an `ike` protocol component. It points at the key
exchanges it names, and keeps its proposals as written. A WireGuard tunnel
points at X25519 and says how many of its peers have a preshared key.

### What can do post-quantum

Each library, Java and Go program with a post-quantum key exchange has
CycloneDX's `provides` link to that algorithm, such as X25519MLKEM768. For
libssh the algorithms are `mlkem768x25519-sha256` and
`sntrup761x25519-sha512`, where sntrup761 is a post-quantum key exchange that SSH uses.

`provides` says what the software *can* do. To see whether a setting stops it,
read the machine's `clavesight:fips-mode` and `clavesight:crypto-policy`
properties. For software in an image or a container, read
`clavesight:container-crypto-policy`.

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

### What each certificate holds

| Field | Contents |
| --- | --- |
| `serialNumber` | the serial number |
| `fingerprint` | SHA-256 of the certificate without its signature, as CycloneDX 1.7 defines it |
| `hashes` | the usual fingerprint, of the whole certificate |
| `certificateExtensions` | in the certificate's order, written as OpenSSL does, such as `CA:TRUE, pathlen:0`, with `critical;` first if critical. One CycloneDX does not name has its name and number only |
| `clavesight:certificate-der-base64` | the whole certificate, so nothing is lost |
| `clavesight:issued-by` | the certificate that issued it, also in `dependencies` |

## Reading the results

Each algorithm and key carries these fields, where they apply. The strengths
come from published tables.

| Field | Meaning | Examples |
| --- | --- | --- |
| `nistQuantumSecurityLevel` | strength of a public-key algorithm against a quantum computer | 0 for RSA, elliptic curves and Diffie-Hellman, which it could break; the NIST category (FIPS 203 and 204) for ML-KEM, ML-DSA and hybrids with them |
| `classicalSecurityLevel` | strength in bits against today's computers (NIST SP 800-57 Part 1) | 112: 3DES, RSA 2048. 128: AES-128, P-256, ML-KEM-512. 256: AES-256 |
| `algorithmFamily` | the family, from CycloneDX's list | AES, SHA-2, ECDH, ML-KEM, HMAC, HKDF |
| `oid` | the algorithm's registered identifier | 2.16.840.1.101.3.4.1.46 for AES-256-GCM |

A hybrid is two key exchanges used together, one classical and one
post-quantum. Its classical strength is that of the stronger part. A
signature's is that of the weaker of its key and hash.

Clavesight leaves a field out rather than guess:

| Field | Left out for |
| --- | --- |
| `classicalSecurityLevel` | broken algorithms (MD5, SHA-1, RC4), MACs, key derivations, and where NIST gives none |
| `algorithmFamily` | RSA, hybrid groups and others not on CycloneDX's list |
| `oid` | where no identifier names it exactly: hybrid groups, elliptic curve Diffie-Hellman, AES in CTR mode, shortened MACs such as `hmac-sha1-96`, OpenSSH's `chacha20-poly1305` |

## Limits

- **Facts only.** A CBOM has no verdicts from your
  [security policy](POLICIES.md) and no post-quantum readiness answers. Those
  are opinions, so they are in the other [reports](REPORTS.md). Your own tools
  can apply their own policy, and a CBOM made from scans run with different
  policies never mixes their verdicts.
- **CycloneDX 1.6 tools may refuse it.** Version 1.7 renamed the links between
  components (`relatedCryptographicAssets`) and the curve field
  (`ellipticCurve`).
- **Some details are plain name and value pairs.** CycloneDX has no field for
  things such as settings, so other tools show them as they are or ignore them.
  [CBOM property names](CBOM-PROPERTIES.md) lists them all.
- **DTLS has no CycloneDX type.** Its protocol type is "other", and the
  component is named "DTLS 1.2" and so on.

## Next

- [Reports and results](REPORTS.md): the other formats and the results file.
- [Scan this machine](HOST.md): add your machines to the CBOM.
- [Scanning servers](SERVERS.md): add many servers from a list.
