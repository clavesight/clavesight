> **Share with care.** This report describes weaknesses in the systems it covers, so think before sharing or saving.

# Clavesight report

- **Target:** 127.0.0.1 port 14443 (IP address 127.0.0.1)
- **Service:** TLS
- **Detection:** chosen by user
- **Scanned:** 2026-12-19 19:32:06 UTC, took 0.1 seconds
- **Policy:** Clavesight standard policy, version 2026-12-22 (built-in)

- **Server name sent:** server.example.com

- **Key exchange:** ✅ PQ with fallback (X25519MLKEM768; also accepts classical key exchange)
- **Certificate:** ⚠️ Classical
- **Overall:** ✅ Ready

## Compliant findings

This section lists everything that follows the policy. Where something else would be better, the reason says why.

- ✅ Protocol version: TLS 1.3 (compliant)
- ✅ TLS 1.3 key exchange group: X25519MLKEM768 (compliant)
- ✅ 2 TLS 1.3 cipher suites: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256 (compliant)
- ⚠️ Protocol version: TLS 1.2 (compliant; fallback for clients without post-quantum)
- ⚠️ 7 TLS 1.3 key exchange groups: x25519, x448, secp256r1 (P-256), secp384r1 (P-384), secp521r1 (P-521), ffdhe2048, ffdhe3072 (compliant; fallback for clients without post-quantum)
- ⚠️ 5 TLS 1.2 ECDHE curves: x25519, x448, secp256r1 (P-256), secp384r1 (P-384), secp521r1 (P-521) (compliant; fallback for clients without post-quantum)
- ⚠️ TLS 1.2 DHE group: 2048-bit prime (compliant; FFDH-2048: fallback for clients without post-quantum)
- ⚠️ 3 TLS 1.3 signature schemes: rsa_pss_rsae_sha256, rsa_pss_rsae_sha384, rsa_pss_rsae_sha512 (compliant; post-quantum certificates and keys are not yet widely available)
- ⚠️ 3 TLS 1.2 signature schemes: rsa_pss_rsae_sha256, rsa_pss_rsae_sha384, rsa_pss_rsae_sha512 (compliant; post-quantum certificates and keys are not yet widely available)
- ⚠️ 3 TLS 1.2 signature schemes: rsa_pkcs1_sha256, rsa_pkcs1_sha384, rsa_pkcs1_sha512 (compliant; post-quantum certificates and keys are not yet widely available; PKCS1-v1.5: older RSA signature padding; RSA-PSS is preferred)
- ⚠️ TLS 1.3 cipher suite: TLS_AES_128_GCM_SHA256 (compliant; AES-128: Grover's algorithm halves its strength, so AES-256 is preferred)
- ⚠️ 4 TLS 1.2 cipher suites: TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 (compliant; fallback for clients without post-quantum)
- ⚠️ 2 TLS 1.2 cipher suites: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 (compliant; fallback for clients without post-quantum; AES-128: Grover's algorithm halves its strength, so AES-256 is preferred)
- ⚠️ 2 TLS 1.2 cipher suites: TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384, TLS_DHE_RSA_WITH_AES_256_CBC_SHA256 (compliant; fallback for clients without post-quantum; CBC: the mode does not check integrity itself; AEAD modes are preferred)
- ⚠️ 2 TLS 1.2 cipher suites: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 (compliant; fallback for clients without post-quantum; AES-128: Grover's algorithm halves its strength, so AES-256 is preferred; CBC: the mode does not check integrity itself; AEAD modes are preferred)
- ⚠️ Certificate key: RSA 2048 bits in certificate CN=server.example.com (compliant; RSA: post-quantum certificates and keys are not yet widely available)

## Non-compliant findings

This section lists everything that does not follow the policy, with the reason.

- ❌ TLS 1.2 signature scheme: rsa_pkcs1_sha224 (legacy) (SHA-224: legacy hash; not allowed in TLS 1.3)
- ❌ 4 TLS 1.2 cipher suites: TLS_RSA_WITH_AES_256_GCM_SHA384, TLS_RSA_WITH_AES_128_GCM_SHA256, TLS_RSA_WITH_AES_256_CBC_SHA256, TLS_RSA_WITH_AES_128_CBC_SHA256 (RSA-key-transport: no forward secrecy; quantum-vulnerable)
- ❌ 4 TLS 1.2 cipher suites: TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, TLS_DHE_RSA_WITH_AES_256_CBC_SHA, TLS_DHE_RSA_WITH_AES_128_CBC_SHA (HMAC-SHA-1: deprecated)
- ❌ 2 TLS 1.2 cipher suites: TLS_RSA_WITH_AES_256_CBC_SHA, TLS_RSA_WITH_AES_128_CBC_SHA (RSA-key-transport: no forward secrecy; quantum-vulnerable; HMAC-SHA-1: deprecated)

## Protocol versions

This section lists the versions of the protocol that can be used. Only TLS 1.3, DTLS 1.3 and IKEv2 can carry a post-quantum key exchange.

| VERSION | OFFERED | COMPLIANCE |
|---|---|---|
| TLS 1.3 | yes | ✅ compliant |
| TLS 1.2 | yes | ⚠️ compliant (fallback for clients without post-quantum) |
| TLS 1.1 | no |  |
| TLS 1.0 | no |  |

## Key exchange

Key exchange is how the two sides agree the keys that encrypt the connection. It must be post-quantum to protect traffic recorded today.

### TLS 1.3 groups

The server enforces its own order: this is its preference.

| NAME | TYPE | ID | COMPLIANCE |
|---|---|---|---|
| X25519MLKEM768 | hybrid post-quantum (ML-KEM + elliptic curve) | 0x11EC | ✅ compliant |
| x25519 | elliptic curve | 0x001D | ⚠️ compliant (X25519: fallback for clients without post-quantum) |
| secp256r1 (P-256) | elliptic curve | 0x0017 | ⚠️ compliant (P-256: fallback for clients without post-quantum) |
| x448 | elliptic curve | 0x001E | ⚠️ compliant (X448: fallback for clients without post-quantum) |
| secp384r1 (P-384) | elliptic curve | 0x0018 | ⚠️ compliant (P-384: fallback for clients without post-quantum) |
| secp521r1 (P-521) | elliptic curve | 0x0019 | ⚠️ compliant (P-521: fallback for clients without post-quantum) |
| ffdhe2048 | finite-field Diffie-Hellman | 0x0100 | ⚠️ compliant (FFDH-2048: fallback for clients without post-quantum) |
| ffdhe3072 | finite-field Diffie-Hellman | 0x0101 | ⚠️ compliant (FFDH-3072: fallback for clients without post-quantum) |

### TLS 1.2 and older: ECDHE curves

The server follows the client's order: Clavesight offered best to worst.

| NAME | ID | COMPLIANCE |
|---|---|---|
| x25519 | 0x001D | ⚠️ compliant (X25519: fallback for clients without post-quantum) |
| x448 | 0x001E | ⚠️ compliant (X448: fallback for clients without post-quantum) |
| secp256r1 (P-256) | 0x0017 | ⚠️ compliant (P-256: fallback for clients without post-quantum) |
| secp384r1 (P-384) | 0x0018 | ⚠️ compliant (P-384: fallback for clients without post-quantum) |
| secp521r1 (P-521) | 0x0019 | ⚠️ compliant (P-521: fallback for clients without post-quantum) |

### TLS 1.2 and older: DHE prime sizes

| SIZE | COMPLIANCE |
|---|---|
| 2048 bits | ⚠️ compliant (FFDH-2048: fallback for clients without post-quantum) |

### TLS 1.2 and older: other

- **RSA key transport (no forward secrecy):** yes

## Cipher suites

A cipher suite is a combination of algorithms that a connection can use. In TLS 1.2 and older it includes the key exchange; in TLS 1.3 only the encryption.

### TLS 1.3

The server follows the client's order: Clavesight offered best to worst.

| NAME | KEY EXCHANGE | AUTHENTICATION | ID | COMPLIANCE |
|---|---|---|---|---|
| TLS_AES_256_GCM_SHA384 | see TLS 1.3 groups | see TLS 1.3 signature schemes | 0x1302 | ✅ compliant |
| TLS_CHACHA20_POLY1305_SHA256 | see TLS 1.3 groups | see TLS 1.3 signature schemes | 0x1303 | ✅ compliant |
| TLS_AES_128_GCM_SHA256 | see TLS 1.3 groups | see TLS 1.3 signature schemes | 0x1301 | ⚠️ compliant (AES-128: Grover's algorithm halves its strength, so AES-256 is preferred) |

### TLS 1.2

The server follows the client's order: Clavesight offered best to worst.

| NAME | KEY EXCHANGE | AUTHENTICATION | ID | COMPLIANCE |
|---|---|---|---|---|
| TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 | ECDHE | RSA | 0xC030 | ⚠️ compliant (ECDHE: fallback for clients without post-quantum) |
| TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 | ECDHE | RSA | 0xCCA8 | ⚠️ compliant (ECDHE: fallback for clients without post-quantum) |
| TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 | ECDHE | RSA | 0xC02F | ⚠️ compliant (ECDHE: fallback for clients without post-quantum; AES-128: Grover's algorithm halves its strength, so AES-256 is preferred) |
| TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 | DHE | RSA | 0x009F | ⚠️ compliant (DHE: fallback for clients without post-quantum) |
| TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 | DHE | RSA | 0xCCAA | ⚠️ compliant (DHE: fallback for clients without post-quantum) |
| TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 | DHE | RSA | 0x009E | ⚠️ compliant (DHE: fallback for clients without post-quantum; AES-128: Grover's algorithm halves its strength, so AES-256 is preferred) |
| TLS_RSA_WITH_AES_256_GCM_SHA384 | RSA | RSA | 0x009D | ❌ **non-compliant** (RSA-key-transport: no forward secrecy; RSA: quantum-vulnerable) |
| TLS_RSA_WITH_AES_128_GCM_SHA256 | RSA | RSA | 0x009C | ❌ **non-compliant** (RSA-key-transport: no forward secrecy; RSA: quantum-vulnerable) |
| TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 | ECDHE | RSA | 0xC028 | ⚠️ compliant (ECDHE: fallback for clients without post-quantum; CBC: the mode does not check integrity itself; AEAD modes are preferred) |
| TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 | ECDHE | RSA | 0xC027 | ⚠️ compliant (ECDHE: fallback for clients without post-quantum; AES-128: Grover's algorithm halves its strength, so AES-256 is preferred; CBC: the mode does not check integrity itself; AEAD modes are preferred) |
| TLS_DHE_RSA_WITH_AES_256_CBC_SHA256 | DHE | RSA | 0x006B | ⚠️ compliant (DHE: fallback for clients without post-quantum; CBC: the mode does not check integrity itself; AEAD modes are preferred) |
| TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 | DHE | RSA | 0x0067 | ⚠️ compliant (DHE: fallback for clients without post-quantum; AES-128: Grover's algorithm halves its strength, so AES-256 is preferred; CBC: the mode does not check integrity itself; AEAD modes are preferred) |
| TLS_RSA_WITH_AES_256_CBC_SHA256 | RSA | RSA | 0x003D | ❌ **non-compliant** (RSA-key-transport: no forward secrecy; RSA: quantum-vulnerable) |
| TLS_RSA_WITH_AES_128_CBC_SHA256 | RSA | RSA | 0x003C | ❌ **non-compliant** (RSA-key-transport: no forward secrecy; RSA: quantum-vulnerable) |
| TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA | ECDHE | RSA | 0xC014 | ❌ **non-compliant** (HMAC-SHA-1: deprecated) |
| TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA | ECDHE | RSA | 0xC013 | ❌ **non-compliant** (HMAC-SHA-1: deprecated) |
| TLS_DHE_RSA_WITH_AES_256_CBC_SHA | DHE | RSA | 0x0039 | ❌ **non-compliant** (HMAC-SHA-1: deprecated) |
| TLS_DHE_RSA_WITH_AES_128_CBC_SHA | DHE | RSA | 0x0033 | ❌ **non-compliant** (HMAC-SHA-1: deprecated) |
| TLS_RSA_WITH_AES_256_CBC_SHA | RSA | RSA | 0x0035 | ❌ **non-compliant** (RSA-key-transport: no forward secrecy; RSA: quantum-vulnerable; HMAC-SHA-1: deprecated) |
| TLS_RSA_WITH_AES_128_CBC_SHA | RSA | RSA | 0x002F | ❌ **non-compliant** (RSA-key-transport: no forward secrecy; RSA: quantum-vulnerable; HMAC-SHA-1: deprecated) |

## Signature schemes

Signature schemes are the algorithms that prove a server's identity. A server can only use one that matches the key in its certificate.

No post-quantum certificate was presented. This does not put traffic recorded today at risk, which depends on the key exchange.

### TLS 1.3

| NAME | ID | COMPLIANCE |
|---|---|---|
| rsa_pss_rsae_sha256 | 0x0804 | ⚠️ compliant (RSA: post-quantum certificates and keys are not yet widely available) |
| rsa_pss_rsae_sha384 | 0x0805 | ⚠️ compliant (RSA: post-quantum certificates and keys are not yet widely available) |
| rsa_pss_rsae_sha512 | 0x0806 | ⚠️ compliant (RSA: post-quantum certificates and keys are not yet widely available) |

### TLS 1.2

| NAME | ID | COMPLIANCE |
|---|---|---|
| rsa_pss_rsae_sha256 | 0x0804 | ⚠️ compliant (RSA: post-quantum certificates and keys are not yet widely available) |
| rsa_pss_rsae_sha384 | 0x0805 | ⚠️ compliant (RSA: post-quantum certificates and keys are not yet widely available) |
| rsa_pss_rsae_sha512 | 0x0806 | ⚠️ compliant (RSA: post-quantum certificates and keys are not yet widely available) |
| rsa_pkcs1_sha256 | 0x0401 | ⚠️ compliant (RSA: post-quantum certificates and keys are not yet widely available; PKCS1-v1.5: older RSA signature padding; RSA-PSS is preferred) |
| rsa_pkcs1_sha384 | 0x0501 | ⚠️ compliant (RSA: post-quantum certificates and keys are not yet widely available; PKCS1-v1.5: older RSA signature padding; RSA-PSS is preferred) |
| rsa_pkcs1_sha512 | 0x0601 | ⚠️ compliant (RSA: post-quantum certificates and keys are not yet widely available; PKCS1-v1.5: older RSA signature padding; RSA-PSS is preferred) |
| rsa_pkcs1_sha224 (legacy) | 0x0301 | ❌ **non-compliant** (SHA-224: legacy hash; not allowed in TLS 1.3) |

## Certificates

This section lists the certificates the server sent, and the certificate authorities above each one.

### Certificate 1

- **Subject:** CN=server.example.com
- **Issuer:** CN=server.example.com
- **Host names:** server.example.com
- **Valid:** 2026-12-19 to 2027-03-19
- **Public key:** RSA 2048 bits \[⚠️ compliant (RSA: post-quantum certificates and keys are not yet widely available)\]
- **Signed with:** RSA with SHA-256 (self-signed: the signature is not relied on, so not classified)
- **SHA-256:** 5246a99a3cc3b64fbcdc231d4c55c4ead78caba914fe69574e6f390c98cca2f0
- **Issuer found:** (self-signed)
- **Key identifiers:** subject 361fec57adb15c948039dc7ab2db742ab1f140f3, authority 361fec57adb15c948039dc7ab2db742ab1f140f3
- **Trusted:** no: it does not lead to a certificate authority this machine trusts
- **Seen during:** TLS 1.2 handshake, RSA authentication; standard connection (TLS 1.3)

## Notes

This section lists other things the scan found, which may be worth knowing.

- TLS 1.3 signature schemes: the server went on with the handshake when offered each scheme listed. The signature itself is encrypted in TLS 1.3, so it was not verified directly.
- The line under each cipher suite list says whether the order is the server's own preference or only the order Clavesight offered them in.
- Only the cipher suites, groups and signature schemes Clavesight knows about are tested; anything else the server supports is not shown.
- SSL 2.0 and SSL 3.0 are not tested.

## Problems

This section lists what the scan could not do. The report may be incomplete there.

(none)

## HTTPS request

A web server can send visitors to another address, which may need scanning too.

- **Not made:** no web request made on port 14443, which is not a usual web port, so a redirect would not be seen: use --redirect-check on to make it

