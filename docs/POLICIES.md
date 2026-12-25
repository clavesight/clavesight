# Security policies

A security policy decides which cryptography follows your organisation's
standard. This page explains the two that are built in, and helps you write your
own.

## Contents

- [Quick start](#quick-start)
- [The two built-in policies](#the-two-built-in-policies)
- [Reading the results](#reading-the-results)
- [Write your own policy](#write-your-own-policy)
- [Stop trusting an algorithm](#stop-trusting-an-algorithm)
- [How certificates are judged](#how-certificates-are-judged)
- [Check your policy](#check-your-policy)
- [Next](#next)

## Quick start

```sh
clavesight example.com 443 --full                             # the standard policy
clavesight example.com 443 --full --policy strict             # the strict one
clavesight policy write > my-policy.json                      # copy the standard policy
clavesight example.com 443 --full --policy my-policy.json     # scan with yours
```

A policy changes the verdicts, never the facts. You can judge saved results
again without another scan, such as
`clavesight report --policy strict --name web01`.

## The two built-in policies

Each one answers a different question:

| Policy | The question it answers |
| --- | --- |
| `standard` (the default) | Is this as good as a well-run public system can be today? |
| `strict` | Is this ready for the next step, which not everyone can take yet? |

Today the difference is **certificates and host keys**. Post-quantum ones are not
yet widely available, so `standard` accepts classical ones and `strict` does not.
When everyone can get them, that rule will move into `standard`.

*Classical* means the public-key cryptography used until now: RSA, ECDSA,
Ed25519 and Diffie-Hellman of every kind (X25519, P-256, ECDHE, DHE). A large
quantum computer could break all of it, and a bigger key does not help.

| What | `standard` | `strict` |
| --- | --- | --- |
| Post-quantum key exchange: ML-KEM, or a hybrid such as X25519MLKEM768 | compliant | compliant |
| Classical key exchange, and TLS 1.2, as a **fallback** | compliant | compliant |
| The same where no post-quantum is offered, or classical is chosen first | **non-compliant** | **non-compliant** |
| Classical certificates, certificate authorities and SSH host keys | compliant | **non-compliant** |
| Post-quantum certificates and keys (ML-DSA, SLH-DSA) | compliant | compliant |
| Classical keys that sign software (packages, Secure Boot) | **non-compliant** | **non-compliant** |
| Software with no ML-KEM (host scan) | **non-compliant** | **non-compliant** |
| AES-128 | compliant; AES-256 is preferred | the same |
| Deprecated or weak: SHA-1, 3DES, TLS 1.0, RSA key transport, RSA 1024 bits | **non-compliant** | **non-compliant** |

These are the reasons:

- **Key exchange comes first** because traffic recorded today can be decrypted
  once there is a quantum computer ("harvest now, decrypt later"). A classical
  certificate puts no recorded traffic at risk: it could be forged only once
  there is such a computer.
- **A fallback** is what a server keeps for clients that have no post-quantum
  key exchange. A client that prefers post-quantum gets it, so the server has
  done its part. Only classical encryption counts as a fallback: a server that
  also accepts connections with no encryption is not ready. If the server chooses
  classical first, even that client gets
  classical, and it is no longer a fallback.
- **A hybrid** pairs a classical exchange with ML-KEM (or sntrup761, a
  post-quantum key exchange that SSH uses), and stays safe if either half holds.
  A weak classical half (such as P-224) still fails.
- **AES-128** is rated lower because Grover's algorithm halves the strength of a
  symmetric key. TLS 1.3 requires AES-128 suites, so they are compliant.

### Symmetric ciphers and MACs

A MAC checks that data has not been changed. In SSH and IKE it is chosen
separately from the cipher, so CBC and CTR ciphers depend on it:

| MACs on offer | CBC and CTR |
| --- | --- |
| all sound | the mode does not count against the cipher |
| a weak one (such as `hmac-sha1`) could be chosen | **non-compliant** |
| not known, or disk encryption | compliant; a mode with its own check is preferred |

In an OpenSSH settings file, a missing `MACs` line, or one starting with `+` or
`^`, leaves `hmac-sha1` on. UMAC-64 and UMAC-128 are compliant. HMAC-SHA-1,
HMAC-MD5 and HMAC-RIPEMD-160 are not. SSH compression is not rated.

The policies follow current RFCs, NIST's post-quantum standards and common
guidance. Check them against your own standard.

### Cipher lists in services' settings

A setting such as nginx's `ssl_ciphers HIGH:!aNULL` chooses the cipher suites of TLS
1.2 and older. A host scan works out which suites the list allows, by the rules of OpenSSL
or GnuTLS, and judges each. The built-in policies fail two groups that common lists let in:

| Suites | Why | To leave them out, add |
| --- | --- | --- |
| `AES128-SHA`, `AES256-GCM-SHA384` and others with no `ECDHE` or `DHE` in the name | no forward secrecy | `:!kRSA` |
| those that end in `-SHA` | SHA-1 is deprecated | `:!SHA1` |

This list has neither: `ECDHE+AESGCM:ECDHE+CHACHA20`.

Postfix makes its list from several settings, which are judged together. By default it
also allows anonymous suites, which use no certificate. To leave out all three groups, set
`smtpd_tls_exclude_ciphers = aNULL, kRSA, SHA1`. Older mail servers may then fail to
connect, or send without encryption.

GnuTLS writes its lists in another way, as in Samba's `tls priority`. There,
`NORMAL:-RSA:-SHA1` has neither.

Two files hold a list for programs that do not set their own: `openssl.cnf`
(`CipherString`) and GnuTLS's `/etc/gnutls/config`. They are judged too, in images and
containers as well. A list that changes nothing about the suites, such as `NORMAL` or
`DEFAULT@SECLEVEL=2` in these files, is not.

- **"if its TLS library still has it"** is said of RC4, 3DES, IDEA and SEED, which most
  builds of OpenSSL now leave out. They are listed only if the setting names them, or
  has `MEDIUM`.
- No list can add post-quantum key exchange, so a finding here does not change the
  machine's readiness answer.
- Suites that need a shared secret or a DSA certificate are left out.

## Reading the results

Every algorithm is broken into its building blocks ("primitives"). For example,
`ecdsa_secp256r1_sha256` is ECDSA, P-256 and SHA-256. An algorithm gets the
**worst** verdict of its parts.

| Verdict | Meaning |
| --- | --- |
| compliant | it follows the policy |
| compliant, with a reason after it | it follows the policy, but something else would be better |
| **non-compliant** | it does not follow the policy: change it |
| **not covered** | the policy says nothing about it |

In a policy file and in JSON, the second is `compliant-not-preferred`. In JSON,
the last is `not-covered`. A web page shows the first green and the second
amber.

The lists at the top of a full report put findings with the same reason on one
line:

```text
2 TLS 1.2 cipher suites: TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA (HMAC-SHA-1: deprecated)
```

A finding with a second reason (a small key, SHA-1, no forward secrecy) is
grouped separately, as it needs a different fix. The full report, JSON and CBOM
keep a verdict for every item.

In the compliant list, what needs nothing better comes first. In the
non-compliant list, what is weak today comes before what only a quantum computer
could break. Both have a fixed order, so you can compare two reports line by line. The detail sections
keep the order the server or client sent.

### The policy and the summary

The three lines at the top of a report are worked out from the facts, not from
these verdicts. A policy changes them in two ways only, both in its `readiness`
section:

| Setting | Values |
| --- | --- |
| `classical_certificates` | `allowed` (standard) or `refused` (strict): whether a system with a classical certificate or SSH host key, or an SSH server that accepts only classical login keys, can be **Ready** overall |
| `do_not_trust` | algorithms that [stop counting](#stop-trusting-an-algorithm) as post-quantum |

No policy can make classical key exchange count as ready. Every report names the
policy that it was made with.

### ECDSA names in TLS 1.2

In TLS 1.2, `ecdsa_secp256r1_sha256` and its two siblings only mean "ECDSA with
this hash"; the curve comes from the certificate. The report says so:

```text
ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, using the server's P-384 key)
```

For a listening-mode client without TLS 1.3 it says "on any curve". An
`algorithms` rule must use the whole name as shown.

## Write your own policy

You do not have to repeat a built-in policy. With `"extends": "standard"` or
`"extends": "strict"`, a file lists only your changes. This one allows
elliptic-curve key exchange everywhere while you have not started migrating:

```json
{
  "format": 1,
  "name": "Standard policy, allowing elliptic-curve key exchange for now",
  "version": "2026-12-11",
  "extends": "standard",
  "primitives": {
    "X25519": { "classification": "compliant-not-preferred", "reason": "allowed until our migration" },
    "P-256":  { "classification": "compliant-not-preferred", "reason": "allowed until our migration" },
    "P-384":  { "classification": "compliant-not-preferred", "reason": "allowed until our migration" },
    "ECDHE":  { "classification": "compliant-not-preferred", "reason": "allowed until our migration" }
  }
}
```

Its findings are then compliant, but the summary still says **No PQ**, because
that is a fact about the system.

A classification is `compliant`, `compliant-not-preferred` (say what would be
better in `reason`) or `non-compliant`. If a file uses the earlier words
`recommended` and `acceptable`, Clavesight refuses it and gives the new word for
each.

`format` is the version of the policy file's layout. You may leave it out, which
means 1. A Clavesight too old for a file's format refuses the file and says so.

### Rules for one algorithm

Add an `algorithms` section, keyed by protocol and then by the name in the
report. The protocols are `tls`, `ssh`, `ike`, `oracle`, `pptp`, `vnc` and
`host` (libraries found by `clavesight host`):

```json
  "algorithms": {
    "tls": {
      "SecP256r1MLKEM768": { "classification": "compliant-not-preferred", "reason": "hybrid, allowed during migration" }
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
| `classical-fallback` | classical key exchange and TLS 1.2, where a client that prefers post-quantum gets it |
| `hybrid-classical` | the classical half of a hybrid with ML-KEM or sntrup761 |
| `strong-mac` | SSH and IKE ciphers when every possible MAC passes |
| `weak-mac` | SSH and IKE ciphers when a non-compliant MAC could be chosen |
| `software-signing` | keys a machine trusts to sign software: package keys and Secure Boot (host scan) |

The most specific rule wins: a root rule, then a `certificate-authority` rule,
then the general one. Cipher suites, protocol versions and libraries have no
use, so only general rules apply to them.

The strict policy marks every classical root key as non-compliant, with the
reason that only the CA can replace it. This file accepts P-384 roots, so that a
root you cannot change does not count as a finding:

```json
{
  "name": "Strict policy, accepting P-384 roots",
  "extends": "strict",
  "uses": {
    "certificate-authority-root": {
      "ECDSA": { "classification": "compliant-not-preferred", "reason": "the CA must move to a post-quantum key, not you" },
      "P-384": { "classification": "compliant-not-preferred", "reason": "the CA must move to a post-quantum key, not you" }
    }
  }
}
```

Both built-in policies treat classical `software-signing` keys in that way, with
the reason that only the publisher can replace the key.
A rule for `software-signing` can accept the ones you choose.

### Names

Capitals, hyphens, underscores, dots and spaces do not matter in primitive
names: `p256`, `P_256` and `P 256` all mean `P-256`. Common other names work
too, such as `secp256r1`, `prime256v1`, `ffdhe2048`, `TDES` and `TLSv1.2` (the
list is in `internal/judge/policy/aliases.go`). Reports use the standard's own name.

| Mistake | What happens |
| --- | --- |
| a misspelt setting | the file is refused |
| the same name twice in one section | the file is refused |
| text after the end of the policy | the file is refused |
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
  "name": "Standard policy, without lattice cryptography",
  "extends": "standard",
  "readiness": {
    "do_not_trust": {
      "lattice": "weakened by the attack published in January"
    }
  }
}
```

The algorithm then stops counting everywhere: in the summary, the readiness
answers and the verdicts. Each report gives your reason near its top:

```text
Not trusted:  lattice (ML-KEM, ML-DSA, sntrup761), by the policy file: weakened by the attack
              published in January

Key exchange:  No PQ (X25519MLKEM768 is not trusted by the policy file)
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
