# Security policies

The built-in policy is a **post-quantum policy**: it asks "will this survive
a quantum computer?" as well as "is this still considered sound?". So:

- **Classical public-key cryptography is non-compliant**, whatever its size:
  RSA, ECDSA, Ed25519 and Ed448, elliptic-curve and finite-field
  Diffie-Hellman (X25519, P-256, P-384, ECDHE, DHE and so on). A quantum
  computer running Shor's algorithm breaks them all, and a bigger key does
  not help. The reason is the same, and short, wherever it appears
  (whether a key exchange, a curve, a key size or a signature):
  "quantum-vulnerable": broken by a quantum computer (Shor's algorithm);
  replace key exchange with ML-KEM, and signatures and certificates with
  ML-DSA or SLH-DSA. The JSON report of a scan that uses the word has this
  explanation among its verdicts' notes; the text, Markdown and web page reports
  leave it out.
- **A hybrid key exchange passes.** X25519MLKEM768 and the other groups that
  pair a classical exchange with ML-KEM (and SSH's `sntrup761x25519-sha512`
  and `mlkem768x25519-sha256`) stay safe if either half holds, so the
  classical half does not count against them. A weak classical half
  (P-224, say) still does, and so does a plain X25519 with nothing beside it.
  For IKE, a server or client that accepts a post-quantum exchange is
  treated as a hybrid, even if that exchange is optional.
- **The keys of root certificate authorities are acceptable**, as long as they
  are of a sound size (RSA of 2048 bits or more, or an ordinary curve): the
  public trust stores have no post-quantum roots yet, and replacing a root is
  the certificate authority's job, not yours. Server certificates and
  intermediate certificates are not excused.
- **Software that cannot use post-quantum cryptography is non-compliant**
  (host scan): a library, Java, Go program or SSH client with no ML-KEM is
  not acceptable under a post-quantum policy, however recent. The keys of
  root certificate authorities (above) are the one exception.
- **TLS 1.2 and DTLS 1.2 are non-compliant** ("no post-quantum key exchange"): they cannot carry ML-KEM, so a
  server that only does TLS 1.2 can never be post-quantum. Only TLS 1.3 (DTLS
  1.3) can. A server that offers both is still marked, because the older
  version stays open to clients (and attackers) that choose it.
- **Post-quantum algorithms** (ML-KEM, ML-DSA, SLH-DSA) are recommended,
  except the lowest signature levels, ML-DSA-44 and the 128-bit SLH-DSA sets
  (`SLH-DSA-SHA2-128s` and the like), which are acceptable. All twelve
  SLH-DSA parameter sets are named as OpenSSL names them
  (`SLH-DSA-SHA2-192f`, `SLH-DSA-SHAKE-256s`...); a policy file that uses
  SPHINCS+, the pre-standard version, gets a warning.
- **Symmetric cryptography** keeps its ordinary rating, except that AES-128 is
  *acceptable* instead of recommended: Grover's algorithm halves the strength
  of a symmetric key, so AES-256 is preferred. TLS 1.3 requires AES-128 suites,
  so that is not worse than acceptable. It is rated wherever it appears: TLS
  cipher suites, IKE's encryption and integrity, and SSH's ciphers and MACs
  (UMAC-64 and UMAC-128 are acceptable, HMAC-SHA-1, HMAC-MD5 and HMAC-RIPEMD-160
  non-compliant). SSH compression is listed but not rated: it is not
  cryptography.
- **CBC and CTR depend on the MAC.** Neither mode checks integrity itself,
  and SSH and IKE choose the MAC separately from the cipher. If every MAC on
  offer is sound, the mode does not count against the cipher; if a weak one
  (such as `hmac-sha1`) could be chosen, the cipher is non-compliant. For an
  OpenSSH settings file in the host scan, a `MACs` line that is absent, or
  starts with `+` or `^`, leaves `hmac-sha1` in OpenSSH's default list, so it
  counts. Where the MACs are not known, and for disk encryption, the mode is
  *acceptable*.
- Everything deprecated or weak (SHA-1, 3DES, TLS 1.0, RSA key transport,
  RSA of 1024 bits...) is non-compliant, as before.

Almost every server on the internet today therefore has non-compliant
findings, and that is the point: they are the places that will need to change.

To stop a good server showing a wall of red beside its one hybrid group,
the summary at the top of a report puts the findings of one kind that fail
for the same reason on one line: every x25519 or P-256 group the server also
accepts, every ECDHE cipher suite, every RSA signature scheme. Which classical
public-key parts an item uses (ECDHE and RSA, or DHE and RSA) does not split
a line, since the fix is the same, so the reason is given simply as
"quantum-vulnerable". A finding that fails for another reason as well (a small
key, SHA-1, no forward secrecy) is on a line with the others that share that
reason, apart from the rest, because it needs a different fix. A line for
more than one item starts with how many there are; for example
`2 TLS 1.2 cipher suites: TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
TLS_DHE_RSA_WITH_AES_256_CBC_SHA (quantum-vulnerable; HMAC-SHA-1: deprecated)`.
Each item in the full report, the JSON and the CBOM still has its own
verdict.

The **compliant findings**, above them, are grouped in the same way, the
recommended ones first and then the acceptable ones, so the report shows
what is already good before what needs to change. Each line says which of
the two it is, and why something is only acceptable:
`TLS 1.3 cipher suite: TLS_AES_128_GCM_SHA256 (acceptable; AES-128: Grover's
algorithm halves its strength, so AES-256 is preferred)`. The JSON report has
both lists among its [verdicts](REPORTS.md#the-json-report-facts-and-verdicts), as
`compliant` and `non_compliant`.

Both lists are in a fixed order: each kind of thing together (encryption,
key exchange, cipher suites and so on), and within a kind best first, in
the order Clavesight itself would offer them. They do not follow the order
the server or client sent, so two reports can be compared line by line.
That order is a fact about the other side, and the report's detail
sections keep it: a server's preference where it enforces one, a client's
offers (such as an IKE client's proposals) as the client sent them.
Whether a system could move at all is the separate readiness answer (see
[Post-quantum readiness report](REPORTS.md#post-quantum-readiness-report)). If you need
to accept classical cryptography for now, change the policy (below).

Every algorithm is broken down into its building blocks ("primitives"),
for example `ecdsa_secp256r1_sha256` into ECDSA, P-256 and SHA-256. The
policy classifies each primitive, and an algorithm gets the **worst**
classification of its primitives.

Some names say more than the protocol means. In TLS 1.2 the three ECDSA
signature schemes named after a curve (`ecdsa_secp256r1_sha256`,
`ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512`) only mean "ECDSA
with this hash", and the curve is that of the certificate's key; only
TLS 1.3 ties them to the curve. In the TLS 1.2 list they are therefore shown
with the key that actually signed, such as
`ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, using the server's P-384 key)`
(primitives ECDSA, P-384, SHA-256): the name is the protocol's, and the
brackets say what it means here. A client in listening mode that does not offer
TLS 1.3 gets `ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, on any curve)`,
with no curve. A policy
`algorithms` rule for one of these must use the name as shown.

The built-in policy follows current RFCs, NIST's post-quantum standards and
common guidance; review it against your organisation's own standard.

To see the built-in policy, which is also a starting point for your own:

```sh
clavesight -write-policy > my-policy.json
```

To scan with your own policy:

```sh
clavesight -policy my-policy.json example.com 443
```

A policy file does not have to repeat the whole built-in policy. With
`"extends_default": true` it lists only the changes. This one allows
elliptic-curve key exchange for now, for an organisation that has not started
its migration, while certificates (which use ECDSA or RSA) stay non-compliant:

```json
{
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

To make an exception for one algorithm, add an `algorithms` section. It
is keyed by protocol (`tls`, `ssh`, `ike`, `oracle`, `pptp`, `vnc`, and `host`
for libraries found by `clavesight host`), then by the algorithm's name
as shown in the report:

```json
  "algorithms": {
    "tls": {
      "SecP256r1MLKEM768": { "classification": "acceptable", "reason": "hybrid, allowed during migration" }
    }
  }
```

### Rules for one use

A `uses` section classifies a primitive differently for one way of using
it, and leaves the general rule in force everywhere else. There are
these uses:

| Use | Covers |
| --- | --- |
| `key-exchange` | TLS groups and curves, DHE primes, SSH key exchange, IKE groups |
| `end-entity` | the server's own certificate key, the signatures it makes in the handshake (TLS signature schemes), SSH host keys and host key algorithms |
| `certificate-authority` | all certificate authorities: what the two below cover, and the schemes a client accepts in certificates |
| `certificate-authority-root` | the key in a root certificate (self-signed, whether the server sent it or it came from the trust store), and OpenSSH certificate authority keys |
| `certificate-authority-intermediate` | the key in an intermediate certificate and the signature on it (a cross-signed root that a server sends in its chain counts as an intermediate there) |
| `hybrid-classical` | the classical half (X25519, P-256 and so on) of a hybrid key exchange such as X25519MLKEM768, which the built-in policy accepts (see above). Used only when the key exchange also contains ML-KEM or sntrup761 |
| `strong-mac` | SSH and IKE ciphers, when every MAC (IKE: integrity algorithm) that could be chosen with them passes. The built-in policy rates CBC and CTR recommended here. A mode the general rules make non-compliant stays so |
| `weak-mac` | SSH and IKE ciphers, when a non-compliant MAC could be chosen with them. The built-in policy rates CBC and CTR non-compliant here |
| `software-signing` | the keys a machine trusts to sign the software it installs or starts: package-signing keys (apt, rpm, FreeBSD's pkg) and Secure Boot's keys (host scan). Like a root's key, only its publisher can replace it, so the built-in policy accepts RSA of 2048 bits or more and elliptic curves here |

The most specific rule wins: a rule under `certificate-authority-root`
applies to roots, then one under `certificate-authority`, then the
general rule. Roots and intermediates can therefore be treated differently,
for example to accept the roots of the trust store (the built-in policy
does) but hold roots you operate yourself to a larger key:

```json
  "uses": {
    "certificate-authority-root": { "RSA-2048": { "classification": "non-compliant", "reason": "root keys of 3072 bits or more" } }
  }
```

Each certificate is classified, key and signature, by the role it plays
in the chain: the server's own certificate as `end-entity`, the others
as intermediate or root. A root's signature on itself is never
classified (see below), so a root self-signed with SHA-1 is not flagged,
while an intermediate it signed with SHA-1 is, and one it signed with
SHA-256 is not.

Cipher suites, protocol versions and libraries have no use, so only the
general rules apply to them. This policy also refuses P-256 root certificates,
which the built-in policy accepts:

```json
{
  "name": "Built-in policy, also refusing P-256 roots",
  "extends_default": true,
  "uses": {
    "certificate-authority-root": {
      "P-256": { "classification": "non-compliant", "reason": "P-256 root keys are being phased out" }
    }
  }
}
```

A certificate's signature algorithm, such as ECDSA with SHA-256, does not
say which curve signed it. Clavesight therefore finds the certificate
that did (by checking the signature), and shows the signature with its
key, for example `ECDSA with SHA-256 by ECDSA P-256` (the CBOM uses the
shorter `ECDSA-SHA256 by ECDSA P-256`). The signing key itself
is classified once, on its own certificate under its own role, not again
in every signature it made: a flagged intermediate is reported once, on its
own certificate, and not again on each server certificate it signed.

Servers rarely send their root certificate. While checking the chain,
Clavesight finds the root in the scanning machine's trust store and
adds it to the chain, marked "root from this machine's trust store, not
sent by the server", so its key is classified too. Another machine may
trust a different root for the same chain.

Each certificate also shows **Issuer found**: which certificate issued
it, and how that was decided ("signature checked", or, for SHA-1
signatures that Go will not check, "issuer name and key identifier"),
or "no" when the issuer was neither sent nor in this machine's trust
store. **Key identifiers** lists the certificate's subject key
identifier and the authority key identifier naming its issuer's key. In
the CBOM, each certificate has a `clavesight:issued-by` property and a
`dependencies` entry pointing at its issuer.

The JSON report and the CBOM also keep **everything else the
certificate says**, so it can be looked at later without scanning
again. That applies to the server's certificate and to each one in its
chain. The text, Markdown and web reports do not show these details.

- **In the JSON report:** each certificate has a `details` object. It
  holds the certificate's version; its key usage and extended key usage;
  its basic constraints (whether it is a certificate authority, and its
  path length limit); its IP addresses, email addresses and URIs; and
  where to check it (OCSP servers, issuer certificate addresses, CRL
  distribution points). It also holds its policies, its Certificate
  Transparency timestamps (log and time), and the list of its extensions
  (number, name and whether critical). Last come the SHA-256 hash of the
  certificate without its signature, and the whole certificate itself
  (`der_base64`, which `base64 -d` turns back into a file that
  `openssl x509 -inform der -text` reads). Each certificate in the chain
  also has its serial number and start date.
- **In the CBOM:** each certificate has its `serialNumber`, its
  `fingerprint` (as CycloneDX 1.7 defines it: the SHA-256 hash of the
  certificate without its signature; the usual fingerprint, of the whole
  certificate, is in `hashes`) and its `certificateExtensions`, in the
  certificate's own order. The values are written as OpenSSL writes
  them, for example `CA:TRUE, pathlen:0` or
  `DNS:example.com, IP:192.0.2.1`, with the word `critical;` in front of a
  critical extension. An extension CycloneDX does not name is listed by
  its name and number, without its value. The whole certificate is in
  the `clavesight:certificate-der-base64` property, so nothing is lost.

Keeping the whole certificate adds one or two kilobytes per certificate
to each result, so a results file grows faster than before.

`clavesight host` keeps the same details for the machine's own
certificates and their chains, and for the trust store's roots that are not
in the system's own list (a private CA, or a certificate that is not a CA at
all). A root that is in the list is public and its fingerprint names it
exactly, so its details are left out: keeping hundreds of them would add
hundreds of kilobytes to every result for nothing.

The signature on a **self-signed certificate** (a root, or a server
certificate that signs itself) is not classified: it is trusted because
it is in a trust store, not because of its signature, so for example a
SHA-1 signature on a root does no harm. Its key is still classified.

These rules catch mistakes:

- A primitive the policy does not mention is reported as
  **unclassified**, so gaps in a policy show up.
- A misspelt setting in the file is an error rather than being silently
  ignored.
- Primitive names are matched loosely: capitals, hyphens, underscores,
  dots and spaces do not matter, so `p256`, `P_256` and `P 256` all mean
  `P-256`, and `sha_256` means `SHA-256`. Other common names for the same
  thing work too: `secp256r1` and `prime256v1` for `P-256`, `ffdhe2048`,
  `modp2048` and `dh2048` for `FFDH-2048`, `TDES` for `3DES`, `SHA2-256`,
  `curve25519`, `TLSv1.2` and a few more (the list is in
  `policy/aliases.go`). Reports always show the name the defining standard
  uses (`P-256` as NIST writes it, `brainpoolP256r1` as RFC 5639 does,
  `X25519` as RFC 7748 does). If one section
  names the same primitive twice, under any two of its names (`P-256` and
  `p256`, or `P-256` and `prime256v1`), the file is refused, because it is
  not clear which rule is meant. `Kyber768` and `Dilithium3` are not
  accepted for `ML-KEM-768` and `ML-DSA-65`: they are the pre-standard
  versions, which differ from the final ones, so they give the warning below,
  with a hint.
- A primitive name that Clavesight never reports, such as `P-257`, gives a
  warning before the scan, because a rule for it could never apply:

  ```text
  warning: policy file my-policy.json: primitive "P-257" under "primitives" is not one Clavesight reports, so that rule never applies
  ```

  The scan still goes ahead. `clavesight -write-policy` lists every name
  Clavesight reports.
- Names under `"algorithms"` (a TLS cipher suite, an SSH key exchange, an
  IKE transform...) are matched exactly against what the report shows, with
  the same leniency about capitals, hyphens and underscores
  (`tls_aes_128_gcm_sha256` works). A name that is not one Clavesight knows
  but is one or two characters from one that it does gets a warning with the
  suggestion, because the rule would not apply:

  ```text
  warning: policy file my-policy.json: tls algorithm "TLS_AES_128_GCM_SHA25" under "algorithms" is not a name Clavesight reports, so that rule applies only if a server uses exactly that name (did you mean "TLS_AES_128_GCM_SHA256"?)
  ```

  A name that is not close to any known one is left alone without a warning,
  since a server can offer an algorithm Clavesight has never seen and a
  policy may name it on purpose. The `host` names (libraries and checks) are
  not checked when the file is loaded; `-check-policy` (below) finds them.

To find rules in your policy that do nothing, such as a misspelt name that
the warnings above let through, check it against a results file (one written
with `-save FILE`):

```sh
clavesight -policy my-policy.json -check-policy results.jsonl
```

This classifies the newest saved result of every server, client and host
again with your policy and lists the rules of your file (not the built-in
ones it extends) that decided nothing: no result used that name, or a more
specific rule always took its place. It is a prompt to look, not a list of
mistakes: a rule for something these results do not show is listed too. Add
`-site name` to use one site's results only.
