# How a network scan works

This page explains how Clavesight scans a server over the network, and how
listening mode reads what a client offers. It is part of
[How Clavesight works](INTERNALS.md), which covers the ideas behind every scan.

---

## Contents

1. [Choosing the protocol](#choosing-the-protocol)
2. [TLS](#tls)
3. [SSH](#ssh)
4. [IKE (IPsec VPNs)](#ike-ipsec-vpns)
5. [QUIC and DTLS](#quic-and-dtls)
6. [Other protocols](#other-protocols)
7. [Lists of servers and nmap](#lists-of-servers-and-nmap)
8. [Listening mode: scanning clients](#listening-mode-scanning-clients)
9. [Next](#next)

---

## Choosing the protocol

The name is looked up once, so every probe reaches the same address. If the name
has several, Clavesight scans the first that accepts a TCP connection, trying up
to four. Over UDP the scan moves on only when
an address says nothing at all, and the report names it.

Many services speak first (SSH, SMTP, IMAP, POP3, FTP, MySQL), so Clavesight
waits two seconds for a greeting and recognises it. A silent service is
judged by its port number, and otherwise treated as TLS. Labels such as
"LDAPS" that come only from the port number are guesses, and the report
says so. `--protocol` overrides all of this.

---

## TLS

TLS is where most post-quantum work is happening, so it gets the most
thorough scan.

- **How:** Clavesight writes its own TLS opening messages (ClientHellos)
  rather than using Go's TLS library, which cannot offer only chosen
  signature schemes and has no classic Diffie-Hellman. It never completes a
  handshake.
- **Versions, cipher suites, groups and signature schemes** are found by
  offering a list, noting what the server picks, removing that and asking
  again. This finds everything with few connections.
- **Refused, or turned away?** Some servers refuse an offer by hanging up;
  others hang up on an address that connects too quickly. When a server hangs up,
  Clavesight waits a second and asks again. If it hangs up again, an offer it
  has already answered shows which of the two it is.
- **TLS 1.3 groups, including ML-KEM:** Clavesight sends no key, so the
  server has to name the group it wants. This means no post-quantum keys
  have to be made to find out whether ML-KEM is accepted. Erlang 28.3 and 28.4
  fail when they should name a post-quantum group, though they accept one from
  a client that sends its key at once. A server that refuses for an odd reason is
  therefore asked once more, with keys.
- **TLS 1.3 signature schemes** are encrypted in the server's reply, so
  they are found by offering one family at a time. These results are
  inferred, and the report marks them as such.
- **Older TLS curves** are tested in groups rather than one at a time,
  because some servers would then also change the certificate they send. A
  server that keeps choosing its certificate's own curve is asked once
  without it. If it refuses, a note says that other curves may be missing.
- **Preference:** each list is offered a second time in reverse order. If
  the server still picks the same first item, it enforces its own order,
  and the report shows that order. A server that ranks a classical group
  above a post-quantum one gets a finding.
- **Certificates** are checked against the system's trusted roots, with the
  name checked separately so the root is known even when the name does not
  match.
- **Cut off:** when connections could be made and then no longer can, Clavesight tries
  again: once after a timeout, twice after a refusal. Then it stops, as each
  further offer would wait for nothing and could prolong a block.
- **Site names:** a server that refuses every handshake is tried once more without
  the site name, and the report says if that was what it needed. Some servers, such as
  Caddy, choose the key exchange and only then refuse the name. Their key
  exchange is reported, and what they did not say about TLS 1.2 is "unknown".
- **STARTTLS** protocols (SMTP, IMAP, LDAP, PostgreSQL, XMPP and others)
  first have the plain conversation that leads to TLS, on every connection.
  SQL Server carries TLS inside its own packets and is scanned twice, as its
  two modes can differ.
- **HTTPS redirects:** on usual web ports one `GET /` request shows where
  users are sent, which may be another server. It is not made on unusual
  ports, because a different kind of service there (a printer, a logging
  service) might print or keep it. On a port that does not say what the
  service is, a handshake offers HTTP (ALPN) and sends nothing after it: a
  server that picks it is named HTTPS.

---

## SSH

The server's first message lists every algorithm it supports, so one
connection gives the key exchanges (including `mlkem768x25519-sha256` and
`sntrup761x25519-sha512`), ciphers and MACs. One part-finished handshake
for each host key type fetches the host keys.

---

## IKE (IPsec VPNs)

Only the first, unencrypted exchange is used. Clavesight proposes an
algorithm together with a key for a *different* group. A reply of "wrong
key" means the algorithm is accepted, and "no proposal chosen" means it is
not. No real keys are made and the server keeps no state. ML-KEM is
tested the same way, as the first exchange and as an additional one. If it is accepted, one more
offer of the groups without it shows whether it is required: only an
explicit refusal counts, so a lost reply never makes a server look
better than it is. In the same way, a server that never answers an offer of
ML-KEM is "unknown", not without it.

A UDP packet can be lost, so each offer is sent again until the timeout: soon at first,
going by how quickly the server has answered before, and then further and further apart.

When an offer gets no answer, Clavesight repeats the one that every scan starts with,
which this server has answered before. If that gets no answer either, the server has
stopped answering altogether, and the scan ends there.

If ML-KEM is accepted but not required, Clavesight also makes an offer with two
proposals: one with ML-KEM, then one without it. The answer says which the server
chose, and that is what a client that prefers ML-KEM would get. strongSwan goes by
its own order, and FortiOS by the client's.

---

## QUIC and DTLS

These are TLS carried over UDP.

- **QUIC** is encrypted from its first packet, so Clavesight completes
  real handshakes with Go's QUIC and TLS code, one for each group. It can
  only test the groups Go knows, and no signature schemes.
- **DTLS** is scanned with the same code as TLS. A translating layer turns
  each TLS message into its DTLS form and back.
- **Cut off:** if a QUIC server that has answered goes silent, Clavesight sends it one
  small offer of classical key exchange. No answer to that either ends the scan. A
  server is "PQ only" if it refused classical key exchange, never if it said nothing.
  A DTLS server that goes silent is sent the first offer it answered, twice.
- **Silence:** over UDP a refusal is often silence, so the wait follows the
  measured round trip time. A silent probe is asked again once, so that a
  lost packet is not taken for a refusal. A DTLS server that sends alerts refuses in
  words, so its silence is asked about four times. If the offer of a version is still
  unanswered, the report says that the answer is not known.

---

## Other protocols

- **OpenVPN:** TLS inside OpenVPN's control channel, scanned with the TLS
  code. With `tls-auth` or `tls-crypt` the server's key file is needed. The
  key is never reported.
- **VNC:** the security types are listed before any login. VNC servers
  block repeated connections, so at most three connections are made. The TLS
  part is one handshake, which shows only what the server chose. Where that
  leaves the answer open, a second offers only the other kind of key exchange:
  classical if the server chose ML-KEM, and ML-KEM if it chose classical.
- **RDP:** TLS after RDP's own short opening exchange.
- **Oracle Net and PPTP** are only recognised. Neither has public-key
  cryptography to list, so each is classified as a whole.

---

## Lists of servers and nmap

`--targets` reads a plain list of servers. Clavesight does not scan nmap's
output directly: "scan every open port" would probe printers and
industrial or medical equipment, which can misbehave. Instead
`clavesight nmap-to-list` turns nmap's XML into a list for a person to read
and edit, with risky ports already commented out. The edited list is the
scope of the scan, and can be kept as its record.

---

## Listening mode: scanning clients

`clavesight listen` turns the scan round. Clavesight waits for a client to connect,
reads its first message (the TLS ClientHello, SSH's algorithm list or IKE's
first proposal), records what it offers, and then refuses politely. For
STARTTLS protocols it plays the server only as far as the start of TLS.
Passwords are never asked for or recorded.

This matters because a client's offer is what decides post-quantum
protection for the connections it makes, and a client cannot be scanned
from outside.

---

## Next

- [How a host scan works](INTERNALS-HOST.md): what is read on a machine.
- [Supported protocols](PROTOCOLS.md): what can be scanned.
- [What has been tested](TESTED.md): the real products tried.
