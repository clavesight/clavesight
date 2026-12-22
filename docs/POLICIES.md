# Security policies

A security policy decides which cryptography counts as acceptable. This page
explains the built-in one, and helps you write your own to match your
organisation's standard.

## Contents

- [Quick start](#quick-start)
- [What the built-in policy says](#what-the-built-in-policy-says)
- [Reading the results](#reading-the-results)
- [Write your own policy](#write-your-own-policy)
- [Stop trusting an algorithm](#stop-trusting-an-algorithm)
- [How certificates are judged](#how-certificates-are-judged)
- [Check your policy](#check-your-policy)
- [Next](#next)

## Quick start

```sh
clavesight policy write > my-policy.json                           # copy the built-in policy
clavesight example.com 443 --policy my-policy.json --full   # scan with yours
```

Policies change the verdicts, never the facts. They can also make the
[readiness answers](INTERNALS.md#facts-policy-and-readiness) stricter, if you
[stop trusting an algorithm](#stop-trusting-an-algorithm). You can judge saved
results again, such as `clavesight report --policy my-policy.json --name web01`.

## What the built-in policy says

It is a **post-quantum policy**: it asks "will this survive a quantum
computer?" as well as "is this still considered sound?".

| What | Verdict |
| --- | --- |
| Classical public-key cryptography: RSA, ECDSA, Ed25519, Ed448, Diffie-Hellman of every kind (X25519, P-256, ECDHE, DHE) | **non-compliant** |
| Hybrid key exchange, such as X25519MLKEM768 | passes |
| ML-KEM, ML-DSA, SLH-DSA | recommended; ML-DSA-44 and 128-bit SLH-DSA are acceptable |
| TLS 1.2 and DTLS 1.2 | **non-compliant**: no post-quantum key exchange |
| Software with no ML-KEM (host scan) | **non-compliant** |
| Root certificate keys (RSA, ECDSA, Ed25519): quantum-vulnerable like any other, with the reason "only the CA can replace the key" | **non-compliant** |
| AES-128 | acceptable; AES-256 is preferred |
| Deprecated or weak: SHA-1, 3DES, TLS 1.0, RSA key transport, RSA 1024 bits | **non-compliant** |

Almost every server today has non-compliant findings, so do not be alarmed by a long list. They are the places that will need to change, and the report gives the reason for each.

The reasons behind these:

- **Quantum-vulnerable** means a quantum computer could break it (Shor's
  algorithm), and a bigger key does not help. Replace key exchange with ML-KEM,
  and signatures with ML-DSA or SLH-DSA.
- **A hybrid** pairs a classical exchange with ML-KEM (or sntrup761, a post-quantum key exchange that SSH uses), and stays
  safe if either half holds. A weak classical half (such as P-224) still fails.
  For IKE, accepting a post-quantum exchange counts as hybrid.
- **Root keys** are excused because there are no public post-quantum roots yet,
  and replacing one is the authority's job, not yours. Server and intermediate
  certificates are not excused.
- **TLS 1.2** fails even on a server that also offers 1.3, because clients and
  attackers can choose it.
- **AES-128** is rated lower because Grover's algorithm halves the strength of a
  symmetric key. TLS 1.3 requires AES-128 suites, so they are not worse than
  acceptable.

### Symmetric ciphers and MACs

A MAC checks that data has not been changed. In SSH and IKE it is chosen
separately from the cipher, so CBC and CTR ciphers depend on it:

| MACs on offer | CBC and CTR |
| --- | --- |
| all sound | the mode does not count against the cipher |
| a weak one (such as `hmac-sha1`) could be chosen | **non-compliant** |
| not known, or disk encryption | acceptable |

In an OpenSSH settings file, a missing `MACs` line, or one starting with `+` or
`^`, leaves `hmac-sha1` on. UMAC-64 and UMAC-128 are acceptable. HMAC-SHA-1,
HMAC-MD5 and HMAC-RIPEMD-160 are not. SSH compression is not rated.

The policy follows current RFCs, NIST's post-quantum standards and common
guidance. Check it against your own standard.

## Reading the results

Every algorithm is broken into its building blocks ("primitives"). For example,
`ecdsa_secp256r1_sha256` is ECDSA, P-256 and SHA-256. An algorithm gets the
**worst** verdict of its parts.

| Verdict | Meaning |
| --- | --- |
| recommended | use it |
| acceptable | allowed, but there is better |
| **non-compliant** | change it |
| **unclassified** | your policy says nothing about it |

The summary at the top of a report puts findings that fail for the same reason
on one line, so that one good hybrid group does not sit beside a wall of red:

```text
2 TLS 1.2 cipher suites: TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, TLS_DHE_RSA_WITH_AES_256_CBC_SHA (quantum-vulnerable; HMAC-SHA-1: deprecated)
```

A finding with a second reason (a small key, SHA-1, no forward secrecy) is
grouped separately, as it needs a different fix. The full report, JSON and CBOM
keep a verdict for every item.

Compliant findings are grouped the same way, recommended first. Both lists have
a fixed order, so you can compare two reports line by line. The detail sections
keep the order the server or client sent.

A verdict is not the readiness answer. For that, see the
[readiness report](REPORTS.md#post-quantum-readiness-report).

### ECDSA names in TLS 1.2

In TLS 1.2, `ecdsa_secp256r1_sha256` and its two siblings only mean "ECDSA with
this hash"; the curve comes from the certificate. The report says so:

```text
ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, using the server's P-384 key)
```

For a listening-mode client without TLS 1.3 it says "on any curve". An
`algorithms` rule must use the whole name as shown.

## Write your own policy

You do not have to repeat the built-in policy. With `"extends_default": true`, a
file lists only your changes. This one allows elliptic-curve key exchange while
you have not started migrating; certificates stay non-compliant:

```json
{
  "format": 1,
  "name": "Built-in policy, allowing elliptic-curve key exchange for now",
  "version": "2026-12-11",
  "extends_default": true,
  "primitives": {
    "X25519": { "classification": "acceptable", "reason": "allowed until our migration" },
    "P-256":  { "classification": "acceptable", "reason": "allowed until our migration" },
    "P-384":  { "classification": "acceptable", "reason": "allowed until our migration" },
    "ECDHE":  { "classification": "acceptable", "reason": "allowed until our migration" }
  }
}
```

`format` is the version of the policy file's layout. You may leave it out, which
means 1. A Clavesight too old for a file's format refuses the file and says so.

### Rules for one algorithm

Add an `algorithms` section, keyed by protocol and then by the name in the
report. The protocols are `tls`, `ssh`, `ike`, `oracle`, `pptp`, `vnc` and
`host` (libraries found by `clavesight host`):

```json
  "algorithms": {
    "tls": {
      "SecP256r1MLKEM768": { "classification": "acceptable", "reason": "hybrid, allowed during migration" }
    }
  }
```

### Rules for one use

A `uses` section judges a primitive differently for one way of using it:

| Use | Covers |
| --- | --- |
| `key-exchange` | TLS groups and curves, DHE primes, SSH key exchange, IKE groups |
| `end-entity` | the server's own certificate key, its handshake signatures, SSH host keys |
| `certificate-authority` | all authorities, and the schemes a client accepts in certificates |
| `certificate-authority-root` | keys in root certificates, and OpenSSH authority keys |
| `certificate-authority-intermediate` | keys and signatures of intermediate certificates, including cross-signed roots a server sends |
| `hybrid-classical` | the classical half of a hybrid with ML-KEM or sntrup761 |
| `strong-mac` | SSH and IKE ciphers when every possible MAC passes |
| `weak-mac` | SSH and IKE ciphers when a non-compliant MAC could be chosen |
| `software-signing` | keys a machine trusts to sign software: package keys and Secure Boot (host scan) |

The most specific rule wins: a root rule, then a `certificate-authority` rule,
then the general one. Cipher suites, protocol versions and libraries have no
use, so only general rules apply to them.

The built-in policy marks every classical root key as non-compliant, as any
other key would be, but says only the CA can replace it. This rule accepts P-384
roots instead, so that a root you cannot change does not count as a finding:

```json
{
  "name": "Built-in policy, accepting P-384 roots",
  "extends_default": true,
  "uses": {
    "certificate-authority-root": {
      "ECDSA": { "classification": "acceptable", "reason": "the CA must move to a post-quantum key, not you" },
      "P-384": { "classification": "acceptable", "reason": "the CA must move to a post-quantum key, not you" }
    }
  }
}
```

The built-in policy treats `software-signing` keys the same way: classical keys
are non-compliant, with the reason that only the publisher can replace the key.
A rule for `software-signing` can accept the ones you choose.

### Names

Capitals, hyphens, underscores, dots and spaces do not matter in primitive
names: `p256`, `P_256` and `P 256` all mean `P-256`. Common other names work
too, such as `secp256r1`, `prime256v1`, `ffdhe2048`, `TDES` and `TLSv1.2` (the
list is in `internal/judge/policy/aliases.go`). Reports use the standard's own name.

| Mistake | What happens |
| --- | --- |
| a misspelt setting | the file is refused |
| one primitive named twice in a section, such as `P-256` and `p256` | the file is refused |
| a primitive Clavesight never reports, such as `P-257` | a warning; the scan goes ahead |
| `Kyber768`, `Dilithium3` or SPHINCS+ (pre-standard versions) | a warning with a hint |
| an algorithm name close to a known one | a warning with a suggestion |

```text
warning: policy file my-policy.json: tls algorithm "TLS_AES_128_GCM_SHA25" under "algorithms" is not a name Clavesight reports, so that rule applies only if a server uses exactly that name (did you mean "TLS_AES_128_GCM_SHA256"?)
```

An algorithm name that is not close to any known one gets no warning, as a
server can offer something new. `host` names are not checked when the file is
loaded. `clavesight policy write` lists every primitive.

## Stop trusting an algorithm

Post-quantum algorithms are young, and one of them may turn out to be weaker than
expected. If that happens, you do not have to wait for a new version of
Clavesight. Name the algorithm in your policy file, and say why:

```json
{
  "name": "Built-in policy, without lattice cryptography",
  "extends_default": true,
  "readiness": {
    "do_not_trust": {
      "lattice": "weakened by the attack published in January"
    }
  }
}
```

The algorithm then stops counting everywhere: in the summary, the readiness
answers and the verdicts. Each report gives your reason:

```text
Not trusted:  lattice (ML-KEM, ML-DSA, sntrup761), by the policy file: weakened by the attack
              published in January

Harvest now, decrypt later:  exposed (X25519MLKEM768 is not trusted by the policy file: weakened by
                             the attack published in January)
```

You do not need to scan again. Judge the results you have already saved:

```sh
clavesight report results.jsonl --policy my-policy.json
```

You can name a whole family, one algorithm, or one size of it:

| Name | What stops counting |
| --- | --- |
| `lattice` | ML-KEM, ML-DSA and sntrup761, which rest on the same kind of mathematics |
| `hash-based` | SLH-DSA |
| `ML-KEM`, `ML-DSA`, `SLH-DSA`, `sntrup761` | that algorithm, in every size |
| `ML-KEM-768`, `ML-DSA-44` and so on | that size only |

Some points to know:

- **A hybrid counts as its classical half.** Without ML-KEM, X25519MLKEM768
  protects no more than X25519 does.
- **Software is judged by what it offers unless told otherwise.** For TLS that is
  ML-KEM-768, and for SSH both ML-KEM-768 and sntrup761. If you stop trusting
  ML-KEM alone, an SSH server that also has sntrup761 is still ready.
- **`do_not_trust` wins over every other rule** in the file.
- **A mistake stops Clavesight.** An unknown name, or one without a reason, is an
  error and not a warning, as your answers would otherwise be too good.
- **You can only make the answers stricter.** A policy file cannot add an
  algorithm that Clavesight does not count.
- **A machine scanned with version 0.4.0 or earlier** has no readiness answer
  under such a policy, as its results do not hold enough to work one out again.

## How certificates are judged

Each certificate's key and signature are judged by its place in the chain: the
server's own as `end-entity`, the others as intermediate or root.

| Point | What happens |
| --- | --- |
| A root's signature on itself, or any self-signed one | not judged: it is trusted because it is in a trust store. Its key is judged |
| Which key signed | found by checking the signature, and shown: `ECDSA with SHA-256 by ECDSA P-256` |
| A weak signing key | reported once, on its own certificate |
| Servers rarely send the root | Clavesight adds it from this machine's trust store, and says so. Another machine may trust a different root |

An intermediate that a root signed with SHA-1 is flagged, but the root's own
SHA-1 signature is not.

Each certificate shows **Issuer found**: which certificate issued it, and how
that was decided ("signature checked"; for SHA-1 signatures that Go will not
check, "issuer name and key identifier"; or "no"). **Key identifiers** lists
its own and its issuer's.

The JSON report and CBOM also keep
[everything else a certificate says](REPORTS.md#certificate-details).

## Check your policy

To find rules that do nothing, check your policy against saved results:

```sh
clavesight policy check my-policy.json results.jsonl
```

It judges the newest result of every server, client and machine again, and lists
the rules in your file that decided nothing. Either no result used that name, or
a more specific rule always won. An algorithm you do not trust is listed too, if
no result used it. It is a prompt to look, not a list of
mistakes. Add `--site NAME` to use one site only.

## Next

- [Scanning servers](SERVERS.md): see your policy at work.
- [Reports and results](REPORTS.md): verdicts in JSON, for your own tools.
- [Host certificates](HOST-CERTIFICATES.md): how a machine's certificates appear.
