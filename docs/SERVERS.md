# Scanning servers

## Scanning one server

Clavesight has two kinds of scan, chosen by the first word:

- `clavesight net …` scans over the network: servers, lists of servers
  and clients. It is the default, so the word `net` can be left out, as
  in all the examples below.
- `clavesight host` scans the machine it runs on (see
  [Scanning this machine](HOST.md)).

To scan a server whose name is literally `host` or `net`, write the
word: `clavesight net host 443`.

Give a host name (or IP address) and a port:

```sh
clavesight example.com 443
clavesight example.com:443          # the same
clavesight [2001:db8::1]:22         # IPv6 addresses go in square brackets
```

Clavesight works out the protocol by itself (TLS, SSH, a mail server
using STARTTLS, and so on; see [Protocols](#protocols)). A scan usually
takes a few seconds and makes 50 to 80 connections to the server. It prints a
short summary and saves the result; add `-report text` for the full report.

Part of a text report:

```text
CLAVESIGHT REPORT
=================
Target:     example.com port 443 (IP address 192.0.2.10)
Service:    HTTPS (TLS)
Scanned:    2026-12-06 16:24:19 UTC, took 2.2 seconds
Policy:     Clavesight built-in policy, version 2026-12-18 (built-in)

COMPLIANT FINDINGS
------------------
  * Protocol version: TLS 1.3 (recommended)
  * TLS 1.3 key exchange group: X25519MLKEM768 (recommended)
  * 2 TLS 1.3 cipher suites: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256 (recommended)
  * TLS 1.3 cipher suite: TLS_AES_128_GCM_SHA256 (acceptable; AES-128: Grover's algorithm halves its strength, so AES-256 is preferred)

NON-COMPLIANT FINDINGS
----------------------
  * Protocol version: TLS 1.2 (no post-quantum key exchange)
  * 2 TLS 1.3 key exchange groups: x25519, secp256r1 (P-256) (quantum-vulnerable)
  * TLS 1.2 cipher suite: TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA (ECDHE, ECDSA: quantum-vulnerable; HMAC-SHA-1: deprecated)
  * Certificate key: ECDSA P-256 in certificate CN=example.com (ECDSA, P-256: quantum-vulnerable)

PROTOCOL VERSIONS
-----------------
  VERSION  OFFERED  COMPLIANCE
  TLS 1.3  yes      recommended
  TLS 1.2  yes      non-compliant (no post-quantum key exchange)
  TLS 1.1  no
  TLS 1.0  no

KEY EXCHANGE
------------
  TLS 1.3 groups
    NAME               TYPE                                           ID      COMPLIANCE
    X25519MLKEM768     hybrid post-quantum (ML-KEM + elliptic curve)  0x11EC  recommended
    x25519             elliptic curve                                 0x001D  non-compliant (X25519: quantum-vulnerable)
    secp256r1 (P-256)  elliptic curve                                 0x0017  non-compliant (P-256: quantum-vulnerable)
    ...
```

Two lines at the top of every report (a server, a client or a machine) give
the answer at a glance:

- **Harvest now, decrypt later** is about key exchange only. An attacker can
  record traffic today and decrypt it once a quantum computer exists, unless
  the key exchange is post-quantum. The answer is *protected* (only
  post-quantum key exchange is accepted), *partly protected* (post-quantum
  is accepted, but so are classical groups or TLS 1.2, so a client that
  cannot do ML-KEM is not protected) or *exposed* (no post-quantum key
  exchange).
- **Post-quantum status** also looks at the certificate. It is *PQC safe*
  (protected, a post-quantum certificate, nothing classical accepted),
  *PQC capable* (post-quantum key exchange and certificate are offered,
  classical still accepted) or *not yet*, with the reason in brackets.
  A classical certificate does not affect harvest now, decrypt later, so it
  only holds this line back. Until post-quantum (ML-DSA) certificates are
  common, most servers will show *not yet*. For SSH the host key takes the
  place of the certificate, and no SSH server has a post-quantum host key yet.

For an IKE (IPsec VPN) server, IKEv2 adds the post-quantum exchange to a
classical one, or uses ML-KEM on its own. If the server accepts ML-KEM, Clavesight also offers no
ML-KEM at all, and the report says whether ML-KEM is **required**. Only a
server that requires it, and does not allow IKEv1, is *protected*; its
classical groups are then judged as half of a hybrid. Where ML-KEM is
optional, or the answer could not be determined, the server is *partly
protected* and its classical groups are judged on their own, as a client
can use one alone. The same applies to the groups in a VPN client's
proposal. Results saved by v0.4.0 and earlier did not check this, so
`-from` treats their ML-KEM as not known to be required. The status line
says *not assessed*, as the scan does not look at the key the server
authenticates with. ML-KEM counts
whether it is the first key exchange or one added to a classical group.

In SSH the client's own list decides which key exchange is used, so the order
the server lists its algorithms in does not change the outcome, and the report
does not call it a preference.

The report goes on to list cipher suites, signature schemes,
certificates, and anything that went wrong during the scan.

A server can only sign with the key in its own certificate, so the signature
schemes it accepts depend on that certificate. A post-quantum signature
(ML-DSA) needs a post-quantum certificate. A sentence under the **Signature
schemes** heading says whether one was presented. A classical certificate
does not affect harvest now, decrypt later (HNDL): only the key exchange
does, so the readiness answer ignores certificates.

Under the cipher suites of each version the report says
whether the server **enforces its own order** (then the list is its
preference) or **follows the client's order**. In that case the list is the order
Clavesight offered them in, which is best first, as a careful client would
(strong authenticated encryption before CBC and weak suites, forward secrecy
before key transport, AES-256 and ChaCha20 before AES-128), so it shows
what such a client is given and says nothing about the server's own
preference. To tell, Clavesight offers the suites once more in the reverse
order, which costs one more connection per version. With fewer than two
suites there is nothing to say.

The key exchange groups (and TLS 1.2's curves) get the same check. If the server
enforces its own order, the groups are listed in that order, and if it ranks a
classical group such as x25519 above a post-quantum one it also accepts, the
summary says so: a client that offers both is likely to be given the classical
group, so the post-quantum group protects nothing. If the server follows the
client's order, a client that puts the post-quantum group first gets it, and
the groups are shown in the order Clavesight offers them: post-quantum first,
then the sound classical groups, then the weak and obsolete ones. The
**compliant findings** and **non-compliant findings** at the top are the
summary to read first: what is already good, then what needs to change.

### Useful options when scanning

| Option | What it does |
| --- | --- |
| `-protocol tls` | Skip the automatic detection and use this protocol (see [Protocols](#protocols) for the names). |
| `-sni www.example.com` | TLS only: the server name to ask for. Use it when scanning by IP address, so the server picks the right certificate. |
| `-timeout 10s` | How long to wait for each connection and reply (default `5s`). Raise it for slow or distant servers. |

---

## Protocols

Most protocols are detected automatically. Where detection relies only
on the port number, or the server uses an unusual port, give
`-protocol` and a name from the table, such as `-protocol smtp`.

| What | `-protocol` | Detected automatically |
| --- | --- | --- |
| TLS (HTTPS, LDAPS, IMAPS, SSL VPN portals, and anything else that starts with TLS) | `tls` | yes (the default when nothing else matches) |
| SSH | `ssh` | yes, from its greeting |
| SMTP, IMAP, POP3, FTP with STARTTLS | `smtp`, `imap`, `pop3`, `ftp` | yes, from their greetings |
| MySQL / MariaDB | `mysql` | yes, from its greeting |
| LDAP StartTLS | `ldap` | on ports 389 and 3268 |
| RDP (Remote Desktop) | `rdp` | on port 3389 |
| PostgreSQL | `postgres` | on port 5432 |
| SQL Server | `mssql` | on port 1433 |
| XMPP (clients) | `xmpp` | on port 5222 |
| XMPP (server to server) | `xmpp-server` | on port 5269 |
| NNTP (news) with STARTTLS | `nntp` | yes, from its greeting |
| ManageSieve (mail filters) with STARTTLS | `managesieve` | yes, from its greeting |
| LMTP (mail delivery to mailboxes) with STARTTLS | `lmtp` | yes if the greeting says LMTP, and on port 24 |
| IRC with STARTTLS | `irc` | yes, from its greeting (a NOTICE), and on port 6667 |
| IKEv2 / IPsec VPN (UDP) | `ike` | on ports 500 and 4500 |
| QUIC, such as HTTP/3 (UDP) | `quic` | no: give `-protocol quic` |
| DTLS (TLS over UDP): CoAP, RADIUS, SNMP, some VPN data channels | `dtls` | on UDP ports 5684, 5683, 2083 and 10161, but only if nothing answers on that TCP port first |
| Oracle Net (detection only) | `oracle` | on port 1521 |
| PPTP VPN (detection only) | `pptp` | on port 1723 |
| VNC remote desktop | `vnc` | yes; silent servers on ports 5900 to 5909 |
| OpenVPN (UDP or TCP) | `openvpn` | on port 1194. If nothing there answers as OpenVPN, the server is detected as on any other port, unless `-openvpn-key` was given |

Some notes:

- `dtls` finds the DTLS versions (1.0, 1.2 and 1.3) the server accepts, and
  for DTLS 1.0 and 1.2 the cipher suites, curves, signature schemes and
  certificate, as a TLS scan does. DTLS 1.3's certificate is encrypted and
  is not read. Pre-shared-key (PSK) cipher suites are offered too (common with
  CoAP). A server that accepts only plain PSK suites has no certificate and no
  public-key cryptography, and the report says so in its notes; the secret
  itself cannot be seen. The PSK suites with a Diffie-Hellman exchange
  (`ECDHE_PSK`, `DHE_PSK`) are listed with their curves and prime sizes, as
  for any other ECDHE or DHE suite, and a server that accepts one is not
  reported as having no public-key cryptography.
  Some VPN servers (ocserv, tried) answer their DTLS port only to a client
  that has already logged in over TCP; the scan then finds nothing.
  The report's headings say "DTLS", and sections with nothing to show for
  DTLS 1.3 are left out. In a CBOM the protocol type is "other", because
  CycloneDX has no DTLS type; each component is named "DTLS 1.2" and so on.
  A server that answers a refused offer with silence, not an alert, makes the
  scan slower: each such check waits about a second and a half on a nearby
  server (more if it is far away, never more than `-timeout`), so a typical
  scan takes 10 to 15 seconds (a probe that gets no answer is made twice
  before it counts as refused, so that one lost packet does not hide a cipher
  suite or version). On a network that loses a lot of packets a scan can still
  miss some results.
- `xmpp-server`, `nntp`, `managesieve`, `irc` and `lmtp` are for scanning
  servers only; listening mode (`-listen`) does not understand their clients.
  NNTP's STARTTLS is offered by the reader service (`nnrpd`), not by INN's
  feed port.

- **VNC** reports each security type the server offers, with the RSA key or
  Diffie-Hellman size where the server reveals it. No password is sent. VNC
  servers block addresses that connect repeatedly without logging in
  (TigerVNC after 5 times), so TLS is not scanned in full: one handshake
  shows the version, key exchange, cipher suite and certificate the server
  chose. Anonymous TLS types are listed but not examined. A scan makes one
  or two connections, so scanning a server several times in a row can get
  you refused for a while.
- **QUIC** (HTTP/3, DNS over QUIC, SMB over QUIC) is not found by
  guessing: give `clavesight -protocol quic example.com 443`. A web server
  that advertises HTTP/3 has its QUIC service scanned as part of the HTTPS
  scan (see [HTTP/3](#http3)). The QUIC report shows the certificate and
  which of these key exchange groups are accepted: X25519MLKEM768,
  SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384 and P-521. It
  shows only the cipher suite the server picked, and no signature schemes.
  The service is named after the protocols the server accepts; a port can
  have several (IIS and SMB over QUIC on Windows). If nothing answers as
  QUIC, one DTLS hello is sent to the same port, because UDP 443 is used
  for DTLS too (a TURN relay for video calls, for example). If a DTLS
  server answers, the port is scanned as DTLS and the report says why; if
  not, the report says neither answered. An SSL VPN's DTLS channel
  (Cisco AnyConnect, ocserv, Fortinet) answers only clients that have
  logged in, so it stays silent: its keys are agreed over TLS on the VPN's
  TCP port, which is the one to scan. The DTLS check costs one more wait
  for the timeout, and only on a silent port. QUIC advertised by a web
  server is not checked for DTLS.
  If ML-KEM offers get no answer, readiness is "unknown": a server or
  firewall may be mishandling their larger first message (for nginx, check
  that `listen ... quic` has `reuseport`).
- **IKEv1** is reported as enabled and non-compliant only if the server
  accepts an IKEv1 offer; its algorithms are not listed. A server that
  answers IKEv1 but accepts nothing is reported as such, without being
  marked: IKEv1 may be switched off. IKEv2 is reported the same way when
  every IKEv2 offer is refused, as by a server set up for IKEv1 only.
- **SQL Server** is scanned in both of its TLS modes (the usual one and
  strict TDS 8.0), each in its own section of the report.
- **Oracle Net** on port 1521 and **PPTP** are only detected. Neither
  offers modern public-key cryptography to list, so each is reported as
  non-compliant as a whole.
- **OpenVPN** gets a full TLS scan of its control channel, over UDP first
  and else TCP; no login is needed. Over UDP a refused offer is met with
  silence, so the scan takes about 25 seconds on a nearby server, more on a
  distant one (TCP: under a second). On other
  ports give `-protocol openvpn`.
- **OpenVPN with `tls-auth` or `tls-crypt`:** such a server ignores anyone
  without its shared key ("no OpenVPN reply"). Give the key file with
  `-openvpn-key ta.key`; which of the two it is, the digest and the key
  direction are worked out by trying them. The key is only used to talk to
  the server and is never put in a report. `tls-crypt-v2` is not supported.
  In a list of targets, each OpenVPN server can have its own key file with
  `openvpn-key=` on its line (see [From a list](#from-a-list)).

[PROTOCOLS.md](PROTOCOLS.md) says which protocols have been tested
against which real products, and what is not supported (WireGuard,
listening mode for QUIC and DTLS clients).

---

## HTTPS redirects

After a TLS scan, Clavesight makes one ordinary web request to the
server. If the page redirects visitors elsewhere, the report says where.
This is common with VPN portals that send users on to a gateway. Three
kinds of redirect are found:

- an HTTP redirect;
- a meta refresh tag in the page;
- a simple JavaScript redirect in the page. The JavaScript is never run;
  the page is only searched for it.

By default (`-redirect-check auto`) the request is made only on the ports
where web servers and VPN portals usually listen: 443, 444, 4433, 4443,
8443, 9443 and 10443. A service of another kind on an unusual port, such
as syslog, a message broker or a printer, may log or print a web request
that it does not understand. On any other port the report says that the
request was not made, so a missing redirect is not mistaken for "there is
none". The request is also never made on ports that normally carry
something else, such as mail, LDAPS, syslog (6514), MQTT (8883), AMQPS
(5671), Redis (6379, 6380), MongoDB (27017) and SNMP (10161, 10162), and
there the report says nothing.

To choose yourself:

```sh
clavesight -redirect-check on vpn.example.com 7443    # a VPN portal on an unusual port
clavesight -redirect-check off -targets servers.txt   # never make the request
```

`on` makes the request on every port, whatever it is. `off` never makes it.
With a list of targets, the choice applies to every target, unless a line
has its own `redirect-check=` (see [From a list](#from-a-list)).

The server the user ends up on may support different cryptography from
the first one. To scan it too:

```sh
clavesight -follow-redirects vpn.example.com 443
```

Only redirects within the same domain are followed (`vpn.example.com`
may lead to `gw2.example.com`, but not to another company's server), at
most three in a row. "The same domain" means the part of the name that one
owner registered, such as `example.de` or `example.co.uk`, as given by the
[Public Suffix List](https://publicsuffix.org) built into the program. The
list includes many shared hosting providers, so a redirect from one
customer's name to another's (`one.herokuapp.com` to `two.herokuapp.com`)
is not followed. For a provider that is not on the list it would be.
Each redirect target's report appears below the
first one, and in the same CBOM.

---

## HTTP/3

A web server tells browsers that it also speaks HTTP/3 with an `Alt-Svc`
header in its answer, such as `Alt-Svc: h3=":443"`. HTTP/3 runs over QUIC
(on UDP), and QUIC has its own TLS 1.3 handshake, which can offer different
key exchanges from the ordinary HTTPS one: a browser that has seen the
header may use either. When the web request described above finds the
header, Clavesight scans the QUIC service too, as part of the same scan:

- the QUIC report appears after the HTTPS request, under its own banner;
- the two summary lines at the top cover both. When the two agree, the
  lines are as for HTTPS alone; when not, each line takes the weaker
  answer and names both, for example `partly protected (TLS protected,
  QUIC exposed)`;
- the readiness report (`-from`) gives the QUIC service a line of its own,
  `www.example.com:443, QUIC on UDP port 443`, after the server's line.
  If the same QUIC service was also scanned on its own (a
  `protocol=quic` line, as `nmap-to-list` writes for UDP port 443), only
  that scan's line is shown, so the service is not listed twice. The
  results file keeps both scans, as they were made;
- the CBOM holds both, with the QUIC protocol named `TLS 1.3 (QUIC on
  www.example.com UDP port 443)`.

The server advertises the service itself, so nothing is guessed, and no time
is spent waiting on a UDP port that may be silent. If the header names
another server (`h3="quic.example.com:443"`), it is treated like a redirect:
scanned only with `-follow-redirects`, and only within the same domain.
Otherwise the report says how to scan it separately.

To leave the QUIC service out:

```sh
clavesight -quic-check off www.example.com 443
```

In a list of targets, `quic-check=off` on a line leaves it out for that
server only. The header is only seen when the web request is made (see
`-redirect-check` above).

---

## Scanning many servers

### From a list

Put one target per line in a text file:

```text
# Comments start with #; blank lines are ignored.
www.example.com 443
mail.example.com:587 protocol=smtp
192.0.2.10 443 sni=www.example.com
[2001:db8::1]:22
10.0.0.5 443 site=london
vpn.example.com 1194 openvpn-key=/etc/keys/vpn.key
vpn2.example.com 1194 openvpn-key="C:\Keys\Head Office\ta.key"
slow.example.com 443 timeout=30s
vpn.example.com 7443 redirect-check=on
shop.example.com 443 quic-check=off
```

The settings `protocol=`, `sni=`, `site=`, `openvpn-key=`, `timeout=`,
`redirect-check=` and `quic-check=` apply to that line only, and override
the command-line options. A value that contains spaces goes in double quotes, as in the
`openvpn-key=` line above.

`timeout=` is a length of time above zero, such as `10s` or `1m30s`: give it
to a slow or distant server without slowing the whole list (`-timeout`).
`redirect-check=` is `auto`, `on` or `off`, as for `-redirect-check`: use
`on` for a web server on an unusual port. `quic-check=` is `on` or `off`, as
for `-quic-check`. A mistake in any of these, or in `protocol=`, is
reported before anything is scanned.

Should a fault in Clavesight stop the scan of one server, that server is
reported as failed with the words "internal error", and the rest of the list
is still scanned (listening mode likewise goes on to the next client).

`openvpn-key=` is for OpenVPN servers that use `tls-auth` or `tls-crypt`,
each of which has its own key file, so one `-openvpn-key` for the whole run
cannot fit them all. A relative path is from the folder Clavesight is run in.
Every key file is read once, before any scanning starts, so a wrong path or a
damaged file is reported at once with its line number (the key itself is never
shown). The setting is an error on a line that sets another `protocol=`. Then:

```sh
clavesight -targets servers.txt
```

`-parallel` sets how many servers are scanned at once (default 4). Keep
it low: each scan makes 50 to 80 connections, and some servers block
clients that make too many. A target that fails does not stop the
others. At the end, a summary of how many targets were scanned and how
many failed goes to standard error.

Without `-report`, each target gets one summary line as its scan finishes, and every result is saved to the results file. Full text reports (`-report text`) are printed one after another as each scan finishes. With
`-report html` or `-report markdown` the whole list becomes one web page or one Markdown
document, printed when the last scan has finished:

```sh
clavesight -targets servers.txt -report html > servers.html
```

It starts with an overview table: one row per target, in the order of the
list, with its service and its two summary lines (harvest now, decrypt later;
post-quantum status). On the web page each target links to its full report
further down. A target that could not be scanned has a row saying why, and
no report. While the scans run, a line on standard error says which have
finished. For the readiness of a whole environment over time, save the
results (they are saved to `clavesight.jsonl` anyway) and use `-from clavesight.jsonl` instead (see the
[post-quantum readiness report](REPORTS.md#post-quantum-readiness-report)).

### From nmap

Clavesight does not search networks for servers itself; nmap does that
well. But "scan every port nmap found open" is more than most security
teams want: it would probe printers (which may print what is sent) and
industrial or medical equipment. For that reason Clavesight does **not** scan nmap's
output directly. `clavesight nmap-to-list` turns nmap's XML output into a
plain list of targets first. Nothing is scanned at that step. You read the
list, change it if you wish, and scan that:

```sh
nmap -p 22,443,993,3389 -oX scan.xml 10.0.0.0/24
clavesight nmap-to-list scan.xml > targets.txt     # nothing is scanned yet
# read targets.txt; delete lines, or add settings such as site=london
clavesight -targets targets.txt
```

The list is also a record of exactly what was scanned, which can go with a
change request or an authorisation. To go without the pause for reading,
the steps can be joined with a pipe (the list still leaves out the ports
below): `nmap ... -oX - | clavesight nmap-to-list - | clavesight -targets -`.

What goes into the list:

- **Which ports:** every open TCP port. QUIC on UDP port 443 (written with
  `protocol=quic`; if QUIC does not answer there, the scan tries DTLS),
  and IKE on UDP ports 500 and 4500 and OpenVPN on UDP
  1194, are included too; that needs an nmap UDP scan (`-sU`, as
  administrator).
- **Which name:** if you gave nmap host names, those names are used, so
  certificates match. Otherwise the IP addresses are.
- **What nmap thought it was:** with nmap's `-sV`, the service name nmap
  guessed is added to the line as a comment, as a hint for the reader. It
  is never used to choose the protocol: Clavesight detects that itself.

**Ports and services that can misbehave when probed are commented out.**
Open ports that printers, industrial control equipment and medical
equipment use, and ports nmap named as one of those services (even on an
unusual port number), are written like this:

```text
192.0.2.10 443
# 192.0.2.7 9100   # LEFT OUT: printer port: may print what is sent
```

and a warning, with the counts, goes to standard error. Review them: search
the list for `LEFT OUT`. To scan one, delete the `# ` at the start of its
line. The ports are 9100, 9101, 9102 and 515 (printers); 102, 502, 2404,
20000, 44818, 1911 and 4911 (industrial control: Siemens S7, Modbus, IEC
104, DNP3, EtherNet/IP, Niagara Fox); and 104, 11112 and 2575 (medical:
DICOM, HL7). The service names are jetdirect, printer, lpd, pdl-datastream,
modbus, mbap, s7comm, iso-tsap, dnp, dnp3, iec-104, iec104, ethernetip, enip,
fox, niagara-fox, bacnet, dicom and hl7.

This is a safety net, not a guarantee: it knows only those ports and
names. The real control is what nmap is asked to scan (its `-p` option,
and the networks it is pointed at).

A plain list can also be piped in: `cat servers.txt | clavesight -targets -`.
