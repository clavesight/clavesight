# Protocol support

Which protocols clavesight can scan, and how confident we are in each.

Last updated: 2026-12-12.

## Tested against real servers

| Protocol | What it was tested against |
| --- | --- |
| TLS (direct) | OpenSSL test server |
| SSH | OpenSSH 10.0. Ciphers, MACs and compression (read from the same KEXINIT message as the key exchange, so no extra connections) checked on OpenSSH 10.0p2 (Debian 13), 2026-12-12. Microsoft's OpenSSH for Windows: 9.5 (built into Server 2025 and the Server 2028 preview) offers no post-quantum key exchange; the 10.4 preview from Win32-OpenSSH, with default settings, offers mlkem768x25519-sha256 first and both sntrup761 names. The report matched `ssh -vv` |
| SMTP STARTTLS | Exim, port 25 |
| RDP | a remote desktop service, port 3389 |
| HTTPS and IPP printing on a printer (ports 443, 631; ordinary TLS) | HP OfficeJet Pro 6970: TLS 1.0 to 1.2, RSA key exchange only (no forward secrecy), 3DES still accepted, 2048-bit self-signed certificate. The cipher suites matched `openssl s_client`, and 3DES (not in openssl) was confirmed with a separate Go client. Ports 80 and 8080 are plain HTTP and reported as such. No IKE service. The raw printing ports (515, 9100) were deliberately not scanned: a printer may print whatever arrives there |
| Windows Server 2028 preview (build 29706): RDP, IIS, HTTP/3, SMB over QUIC | By default RDP and IIS offered TLS 1.2 and 1.3 with X25519MLKEM768; with Windows' other two ML-KEM groups turned on, all three were reported on RDP, HTTPS and QUIC. IIS and SMB over QUIC share UDP port 443, and both were reported. |
| Windows VPN server (RRAS) on the same machine: IKEv2, IKEv1, PPTP | By default: IKEv2 with 1024-bit Diffie-Hellman only (3DES and SHA-1 among the choices), IKEv1 accepted, PPTP answering, no post-quantum key exchange. With a custom policy (P-384, AES-GCM-256, SHA-384) the IKEv2 report matched it. SSTP shares IIS's HTTPS port; no SSTP connection was made |
| VNC (`-protocol vnc`) | TigerVNC 1.15.0 with certificate TLS, anonymous TLS, password and RSA-AES types: the list matched its settings; the TLS handshake chose X25519, no ML-KEM; it refused the address after repeated scans, as expected. x11vnc 0.9.17 with `-ssl -vencrypt`: types listed, ML-KEM chosen. x11vnc without TLS did not answer in the test container, even to a bare connection, so it is untested. On Windows: TightVNC 2.8.91 (VNC password and Tight, both unencrypted) and UltraVNC 1.8.3.2 without its encryption plugin (UltraVNC's own type and VNC password, both unencrypted). TightVNC 4.1.0 with the free licence accepted no connections. RealVNC, Apple Screen Sharing and UltraVNC's encryption plugin have not been tried (RSA-AES with other servers and Apple's type are tested only with a stand-in) |
| NTS key exchange, secure time (port 4460; ordinary TLS) | chrony 4.6.1 (Debian 13): TLS 1.3 only, no post-quantum groups |
| QUIC / HTTP/3 (`-protocol quic`, UDP; also scanned automatically when an HTTPS server advertises HTTP/3 with `Alt-Svc`) | nginx 1.31 (official Alpine image, OpenSSL 3.5): the groups reported matched its settings, and openssl's QUIC client agreed on those checked. Without `reuseport`, ML-KEM offers were answered only some of the time. Caddy 2.11.9: the groups matched `openssl s_client` for default and restricted settings; scanned by IP address it needs `-sni NAME`. IIS on Windows Server 2028 preview given the header `Alt-Svc: h3=":443"; ma=86400` (2026-12-13): the HTTPS scan read it and scanned QUIC on UDP 443 in the same run (HTTP/3 and SMB over QUIC, the same three ML-KEM groups as TCP), and the readiness report gave it its own line; by IP address without `-sni` the QUIC handshake was refused (CONNECTION_REFUSED), so its summary was "unknown". IIS sends no `Alt-Svc` by default. A list with both `172.28.135.60 443` and the same with `protocol=quic` (both `sni=server2028.pqc.test`), 2026-12-13: QUIC was scanned twice (by advert and on its own) and the readiness report showed one QUIC line. An OpenSSL 3.5 `s_server -dtls1_2` on AlmaLinux 10 FIPS scanned with `-protocol quic` (2026-12-13): no QUIC answer, so DTLS was tried and the port scanned as DTLS 1.2 with its certificate; `s_server` serves one client at a time, so it must be fresh for the one-hello check to be answered. CDNs, other QUIC servers, DNS over QUIC and lossy networks have not been tried |
| SNMP over TLS (ports 10161, 10162; scanned as ordinary TLS) | Net-SNMP 5.9.4 (Debian 13). With default settings it refuses every handshake, from `openssl s_client` too. Allowed to (`tlsAlgorithms DEFAULT:@SECLEVEL=0`), it offered TLS 1.0 only, matching openssl |
| IMAP and POP3 STARTTLS | Dovecot 2.4.1, default settings: offered X25519MLKEM768. All checked on Debian 13 (OpenSSL 3.5.10), with every cipher suite and TLS 1.3 group the report listed compared with `openssl s_client` trying each one: they matched exactly. |
| FTP AUTH TLS | vsftpd 3.0.5: one TLS 1.2 cipher suite and only the P-256 group, so no post-quantum key exchange. Same comparison |
| TLS 1.3 server with an ML-DSA-65 certificate (nginx, OpenSSL 3.5.10, Debian 13) | Go's own client gets "handshake failure" (it does not offer ML-DSA in `signature_algorithms_cert`), so clavesight's own small TLS 1.3 client reads the certificate chain; it matched `openssl s_client`. The server's signature is not verified |
| LDAP StartTLS | OpenLDAP 2.6.10: offered X25519MLKEM768. Same comparison. Also an Active Directory domain controller: StartTLS (ports 389, 3268), LDAPS (636) and Global Catalog (3269) offered TLS 1.0 to 1.3 with X25519MLKEM768, and its certificate chain (RSA server key, ML-DSA-65 issuing CA) was read; versions, TLS 1.2 cipher suites, TLS 1.3 groups and chain matched `openssl s_client` |
| PostgreSQL | PostgreSQL 17.12, default settings: only the P-256 group, so no post-quantum key exchange. Same comparison |
| DTLS (`-protocol dtls`, UDP) | libcoap 4.3.4 `coap-server` (Debian 13), CoAP over DTLS on port 5684, built with OpenSSL 3.5.10: DTLS 1.2 only, 11 cipher suites, which matched `openssl s_client -dtls1_2` trying each suite (11 of 11); curves x25519, x448 and P-256; the certificate read. With GnuTLS 3.8.9 (the other libcoap build): DTLS 1.0 (two CBC suites) and 1.2, five curves; its version list was only confirmed as far as `gnutls-cli` getting to the certificate exchange. OpenSSL 3.5's own DTLS server (`openssl s_server`) serves one client at a time, so it cannot be scanned reliably. Net-SNMP 5.9.4 `snmpd` over DTLS (UDP 10161, ECDSA P-256 certificate, OpenSSL 3.5.10): DTLS 1.2 only, 7 cipher suites, five curves, the certificate read, no problems; it took 11 to 13 seconds (20 before the waits were shortened, 6 with the shorter waits alone), because DTLS 1.0, DTLS 1.3 and the end of each list are met with silence, and a silent probe is made twice at 1.5 seconds each. With 10% packet loss on the server, 8 scans in 8 were complete with the second try and 5 in 8 without it. ocserv 1.3.0 (OpenConnect VPN): **cannot be scanned**. Its UDP port ignores every client that has not already logged in over TCP (`gnutls-cli --udp` with a PSK got silence too), so the report says nothing answered, after 15 seconds. Pre-shared-key servers (2026-12-10): libcoap (OpenSSL build) started with `-k`: DTLS 1.2, six PSK suites (five plain PSK, one `ECDHE_PSK`) listed with no certificate; a unit-test server that accepts only a plain PSK suite gets the "no public-key cryptography" note. The `ECDHE_PSK` suite's five curves are listed too (2026-12-10; an OpenSSL client was refused at once for two curves not listed and got past the hello for two that were). `DHE_PSK` is covered by a unit test only. wolfSSL 5.9.4 example server (built with DTLS 1.3 and ML-KEM): DTLS 1.3 with three cipher suites, twelve groups of which X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 are post-quantum hybrids (the same three its own client could negotiate), and the signature scheme of its ECDSA P-256 certificate; it asks every client for a cookie first, which the scan answers. Its DTLS 1.2 mode scanned in full (7 suites, three curves, the certificate). The example server serves one client at a time, so it was run behind a small relay that starts one per client. Not tried: other DTLS 1.3 servers, and VPN data channels other than ocserv. With this server's ECDSA P-256 certificate the curve scan first missed P-384 and P-521 (it also did over TCP); fixed 2026-12-10, see below |
| TLS 1.2 curves of a server with an ECDSA P-256 certificate (`openssl s_server`, OpenSSL 3.5.10) | Fixed 2026-12-10: the scan listed x25519, x448 and P-256 and missed P-384 and P-521, which the server accepts, because it removed each curve found from the next offer, including P-256, which OpenSSL needs to check its own certificate. The certificate's curve now stays in every offer, last. The list now matches `openssl s_client -groups <curve>:P-256` for each curve. A server that prefers its certificate's curve and ranks the others below it still hides them (the scan stops when it picks that curve again) |
| XMPP client STARTTLS | Prosody 13.0.1. Same comparison. Scanning by IP address needs `-sni DOMAIN`, with the XMPP domain |
| XMPP server-to-server STARTTLS (`xmpp-server`, port 5269) | Prosody 13.0.1 (Debian 13): TLS 1.2 and 1.3 with the same groups as its client port; versions matched `openssl s_client -starttls xmpp-server`. It accepted the stream with a made-up sender name (`clavesight.invalid`). Other servers may insist on a real one |
| NNTP STARTTLS | INN 2.7.3 (Debian 13), `nnrpd` reader daemon: every TLS 1.3 group matched `openssl s_client -starttls nntp` tried one group at a time (X25519MLKEM768, x25519, x448, P-256/384/521, ffdhe2048 and 3072). INN's main daemon on port 119 (`innd`, the feed server) does not offer STARTTLS; only `nnrpd` does, so run it on its own port or scan a reader service. `nnrpd` waited 10 to 16 seconds to greet when it could not look up the client's name |
| ManageSieve STARTTLS | Dovecot Pigeonhole 2.4.1 (Debian 13), port 4190: same comparison, identical to the other services on that machine |
| LMTP STARTTLS | Dovecot 2.4.1 (Debian 13), port 24: same comparison. Dovecot's greeting does not say LMTP, so it is recognised by port 24 |
| IRC STARTTLS | InspIRCd 3.18.0 (Docker image, GnuTLS), `starttls` module: TLS 1.0 to 1.3 and the groups listed; versions and the P-256 and P-384 groups were confirmed with a separate client. `openssl s_client -starttls irc` does not work with this server, and `x25519` and `x448` were not confirmed independently. InspIRCd 4 (Debian 13) has no STARTTLS, and UnrealIRCd has not been tried |
| IKEv2 / IPsec VPN (UDP ports 500 and 4500) | strongSwan 6.0.1 (Debian 13) and 6.1.0 (Alpine, for ML-KEM), each given a known list of algorithms. The key exchange groups, ciphers, PRFs, integrity algorithms and ML-KEM sizes reported matched the lists, including servers that allow some algorithms with some groups only, and servers that require ML-KEM. IKEv1 was reported only when strongSwan accepted it. Windows Server 2025's own IKE service, answering through a temporary IPsec rule: the groups, ciphers, PRFs and integrity algorithms matched its built-in default set (3DES, SHA-1 and 1024-bit DH among them) and a custom default set. Windows accepts any post-quantum part of an offer, even a made-up one; clavesight detects this and counts none. strongSwan 6.0.6 (AlmaLinux 10, 2026-12-13) with its default proposal: 41 ciphers found, Camellia-CCM included, each key length listed 256, 192, 128 as offered; its own choice AES-CBC 128, HMAC-SHA2-256, P-256. In FIPS mode it agrees to Curve25519 but cannot make an X25519 key, so it refuses a genuine offer with it: clavesight then makes the offer with the next group and says so in a note (before, the server's choice went undetermined). Whether ML-KEM is required (2026-12-16, strongSwan 6.0.6 in FIPS mode): reported as required when every proposal has it (ML-KEM-768 with ECP-384), also with IKEv1 allowed beside it, and as optional with `ke1_none` or a second, classical proposal. ML-KEM as the first exchange: 768 and 1024 alone were reported as required, and 768 in one proposal with ECP-384 as optional. ML-KEM-512 alone was reported as required, with the server's own choice checked. strongSwan connecting to listening mode with the same ML-KEM-768 proposals was reported the same way. Other vendors have not been tried |
| Syslog over TLS (port 6514) and RELP over TLS (no standard port; scanned as ordinary TLS) | rsyslog 8.2504.0 (Debian 13 packages), `imtcp` with the GnuTLS driver and no client certificates (`anon`), and `imrelp`. The `imtcp` input offered TLS 1.0 to 1.2 but not 1.3, and accepted anonymous cipher suites (checked with `openssl s_client`); RELP offered TLS 1.3. Neither offered post-quantum groups. The scan of port 6514 left nothing in the log. On an odd port, with `-redirect-check on` (before 2026-12-10 the default), the redirect check's `GET /` request was recorded as six log messages (see "HTTPS redirects" below). Retried 2026-12-10 with the new default (`imtcp` on 6514 and 7514, RELP on 2514): nothing was logged by scans of 6514 (skipped silently), of 7514 or 2514 by default (the report says the request was not made), or with `-redirect-check off`; `-redirect-check on` on 7514 logged one `GET /` line. Inputs that require client certificates have not been tried |
| SQL Server (`-protocol mssql`, or port 1433 detected automatically). Both ways of starting TLS are scanned: TDS 7.x (TLS wrapped inside TDS packets, report field `tls`) and strict TDS 8.0 (TLS from the first byte, report field `tls_strict`) | SQL Server 2022 (16.0.4315, official Linux Docker image), port 1433. The TDS 7.x results were checked against an independent handshake with Python's TLS library through a separately written TDS wrapper: same versions and same preferred cipher suite. The cipher suites found match the server's configured list. The scan left nothing in SQL Server's error log apart from its refusal of strict mode. SQL Server 2022 on Linux refuses strict mode (error 17821, "A valid TLS certificate is not configured to accept strict connections") even with a CA-signed certificate for its host name, so the report keeps only TDS 7.x. SQL Server 2025 (official Linux Docker image, port 1433, with a CA-signed certificate): both modes found. Strict mode was checked against `openssl s_client`: same TLS 1.3 cipher and signature type, with or without the `tds/8.0` ALPN name. SQL Server 2025 on Windows (17.0.1000.7, no updates, on the Server 2028 preview, so Windows' own TLS): as installed, TDS 7.x only, TLS 1.2, no post-quantum key exchange. With a certificate naming the server, strict mode was found too, with TLS 1.3 and all three ML-KEM groups (all turned on in Windows beforehand). With forced strict encryption the report says strict only. After Cumulative Update 11 (17.0.5065.9) both modes gave the same versions and groups: TDS 7.x still stopped at TLS 1.2. SQL Server 2022 on Windows has not been tried |
| MySQL / MariaDB (`-protocol mysql`) | MariaDB 11.4 (official Docker image), port 3306: detected from its greeting, 67 connections per scan. Also tested with host blocking turned on: with the default limit of 100 one scan completes and a second is blocked (error 1129), and the scan then stops cleanly. MySQL uses the same protocol but has not been tried |
| Oracle Database TCPS (TLS from the first byte; port 2484 is labelled automatically, 1522 is not) | Oracle AI Database 26ai Free (23.26.4, official Docker image `container-registry.oracle.com/database/free`), TCPS on port 2484 with a self-signed wallet certificate and client certificates requested (the default). Results checked against `openssl s_client`: same versions, preferred TLS 1.3 group (X25519MLKEM768, so Oracle 26ai offers post-quantum hybrid key exchange out of the box), cipher suites and signature type. The certificate is still collected when the listener allows TLS 1.3 only (`SSL_VERSION = 1.3`, which must go in `listener.ora`; the listener ignores it in `sqlnet.ora`). Oracle's own Native Network Encryption on port 1521 is not TLS and is not scanned in full |
| Oracle Net without TLS (port 1521 detected automatically, or `-protocol oracle`). Detection only: one TNS CONNECT for a made-up service; the report says connections use Native Network Encryption (unauthenticated classic Diffie-Hellman) or none, classified through the primitive `Oracle-NNE` | The same Oracle AI Database 26ai Free container, port 1521: the listener refused with error 12514 (unknown service), as expected, and logged one refused connection naming the program `clavesight`. It hides its version (`VSNNUM=0`). A listener that sends its version, and one that asks for the request again (RESEND), are only tested with a stand-in. Whether a server uses NNE or no encryption is not determined |
| PPTP VPN (port 1723 detected automatically, or `-protocol pptp`). Detection only: one Start-Control-Connection-Request, then a polite Stop; no login. PPTP has no public-key cryptography, so it is classified as a whole through the primitive `PPTP` | PoPToP `pptpd` 1.4.0 (Debian 12 package), port 1723: accepted the control connection and reported host name `local`, vendor `linux`, firmware revision 1 (PoPToP's fixed values). Its per-connection process exited after our Stop request. A server that refuses the connection (it still counts as PPTP) is only tested with a stand-in |
| TLS servers on other stacks, and servers set up to behave oddly (2026-12-17; each scan compared with `openssl s_client` 3.5 and GnuTLS 3.8.10, for the TLS versions and TLS 1.3 groups) | nginx 1.18 (OpenSSL 1.1.1) and the current Alpine build, Caddy 2 (Go), HAProxy, Redis 8, Mosquitto 2, PostgreSQL 17, Node, Python and Java 11, 21, 25 and 27 (JSSE): all agreed. Set up oddly, all agreed: TLS 1.3 only; TLS 1.2 with one curve; groups limited to X25519 and P-384; TLS 1.0 and 1.1 switched on (nginx 1.18 with `@SECLEVEL=0`); a client certificate required; an HTTP/2-only ALPN list. A server that refuses clients sending no name (`ssl_reject_handshake`): scanned by IP address it was wrongly called plain HTTP (fixed: the report now says it needs a name), and with `-sni NAME` it agreed. Exim 4.100 on AlmaLinux and FreeBSD, greeting 10 to 17 seconds late: found no TLS before the fix, agreed after it (scans of 20 to 50 seconds). NATS (plain-text `INFO` first, then TLS) is not a protocol clavesight knows: the scan stops with an error naming the greeting |

## VPNs

What clavesight does with each kind of VPN.

| VPN | What clavesight does | Usual port | `-protocol` |
| --- | --- | --- | --- |
| IKEv2 / IPsec | Full scan: key exchange (including ML-KEM), encryption, PRF, integrity and signature hashes. Tested against strongSwan (see above) and the IPsec server in OPNsense 26.7 (below) | UDP 500, 4500 | `ike` |
| IKEv1, including L2TP over IPsec | Detected through the IKE scan and reported as non-compliant (deprecated, RFC 9395); its algorithms are not listed. L2TP itself adds no cryptography | UDP 500, 4500 | `ike` |
| PPTP | Detected and reported as non-compliant: it has no public-key cryptography, and MS-CHAPv2 and RC4 (MPPE) are broken. Tested against a real server (see above) | 1723 | `pptp` |
| SSTP and SSL VPN portals | Scanned as ordinary TLS, so the full TLS report (versions, groups including ML-KEM, signature schemes, certificates). Not tested against these products specifically. See the vendor list below | 443 (some use others, below) | default, or `tls` |
| OpenVPN | Full TLS scan of the control channel. **Tested** against OpenVPN 2.6.14 on Linux over UDP and TCP (identical results) and 2.7.5 in OPNsense 26.7. `tls-auth` (SHA1, SHA256, SHA512) and `tls-crypt` servers need `-openvpn-key FILE` (tested); `tls-crypt-v2` is not supported | 1194 (UDP or TCP) | `openvpn` |
| WireGuard | **Deliberately not scanned.** It always uses X25519 (Curve25519) with nothing to negotiate, so there is nothing to list, and it ignores any handshake that does not already know the server's public key, so it cannot even be detected. It is not quantum-safe unless a pre-shared key is configured, which cannot be seen from outside | UDP 51820 | none |
| DTLS data channels of SSL VPNs (Cisco AnyConnect / Secure Client, OpenConnect, Citrix, Fortinet) | May be scanned with `-protocol dtls` on their UDP port (usually 443); a `-protocol quic` scan that gets no QUIC answer also tries DTLS there. But **ocserv ignores a client that has not logged in** (tested 2026-12-10: no answer, so the report says nothing is there), and the others are not tried; expect the same where the channel is set up only for a logged-in session. The TLS portal of the same product is scanned (row above) | UDP 443 and others | `dtls` |

**SSTP and SSL VPN products scanned as TLS.** Point clavesight at the VPN
portal's address and port. These all use TLS from the first byte; only the
TLS part (the portal and tunnel set-up) is seen, not any separate DTLS/UDP
data channel:

| Product | Usual port |
| --- | --- |
| Microsoft SSTP (Windows Routing and Remote Access) | 443 |
| Cisco AnyConnect / Secure Client (ASA and Firepower), TLS part | 443 |
| Fortinet FortiGate SSL VPN (FortiClient) | 443, 10443 |
| Palo Alto Networks GlobalProtect | 443 |
| Ivanti Connect Secure (formerly Pulse Secure) | 443 |
| Check Point Mobile Access / Remote Access (SSL VPN mode) | 443 |
| SonicWall SMA / NetExtender | 443, 4433 |
| Citrix NetScaler Gateway | 443 |
| F5 BIG-IP Access Policy Manager (APM) | 443 |
| OpenConnect server (`ocserv`) | 443 |
| SoftEther VPN | 443, 5555, 992 |

Some products called "SSL VPN" are OpenVPN underneath: OpenVPN Access
Server, Sophos Firewall's SSL VPN, WatchGuard Mobile VPN with SSL, and the
OpenVPN servers built into pfSense and OPNsense. The OpenVPN scan should
cover them, with `-openvpn-key FILE` (or `openvpn-key=` on a line of a targets list)
where they use `tls-auth` or `tls-crypt`
(several do by default); only OPNsense has been tried.

**OPNsense 26.7** (tested):

- Web interface: TLS 1.2 and 1.3 with X25519MLKEM768. SSH (OpenSSH 10.3)
  offers `mlkem768x25519-sha256` first.
- IPsec (strongSwan 6.0.7) with the "default" proposal: the report matched
  strongSwan's configured list. It includes 3DES and SHA-1, and no ML-KEM.
  The settings offer no post-quantum proposal to choose, although
  strongSwan itself supports ML-KEM.
- IPsec set to IKEv1 only: still answers IKEv2, refusing every offer, and
  is reported that way.
- OpenVPN over UDP and over TCP with `tls-crypt`: identical results, with
  X25519MLKEM768. UDP took 48 seconds and TCP 2. (Since 2026-12-10 the UDP scan of a nearby server takes about 24 seconds: the silence that follows a refused offer is given up on sooner, in proportion to the server's round trip time, see below.)
- Scanning the IPsec server again within a few seconds can leave some
  offers unanswered (strongSwan limits unfinished connections from one
  address). The report says results may be incomplete; wait a minute and
  scan again.

## Clients (listening mode)

`clavesight -listen [address]:port` turns the scanner round: it waits for
clients to connect and reports what each one offers, read from its first
message (the TLS ClientHello, the SSH banner and KEXINIT, or the IKE
client's first request). Each connection is then refused, so the client
reports a failed connection. `-count` sets how many clients to wait for
(default 1, `0` for no limit); `-protocol` may be `auto` (the default),
`tls`, `ssh`, `ike`, or a STARTTLS protocol (`smtp`, `imap`, `pop3`, `ftp`, `ldap`, `rdp`, `postgres`,
`mysql`, `mssql`, `xmpp`; the newer `xmpp-server`, `nntp`, `managesieve`,
`irc` and `lmtp` are for scanning servers only).

Each client's report is added to the
results file (`clavesight.jsonl`, or the file `-save` names), like a server's, and appears in the environment CBOM built
with `-from`. Each client is kept apart by the machine that listened, so
the same client seen by listeners on two machines counts twice. `-site
london` also records the network the listener was in, as for server
scans: clients with reused private addresses at two sites (10.0.0.5 in
London and 10.0.0.5 in Leeds) are then kept apart, and `-from
results.jsonl -site london -report cbom` includes only that site's clients and
servers. For example: `clavesight -listen :8443 -count 0 -site london
-save results.jsonl`.

For STARTTLS clients, clavesight plays the server's part of the plain-text
start: it greets the client, offers STARTTLS and nothing else, answers the
request for TLS with "go ahead", and refuses every other command (no login
is ever accepted). The report shows the whole conversation before TLS
(passwords and the RDP user cookie are never recorded), then the
ClientHello as for any TLS client.

Clients of LDAP, RDP, PostgreSQL, SQL Server and XMPP speak first, so they
are recognised from their first message. Clients of SMTP, IMAP, POP3, FTP
and MySQL wait for the server's greeting, so they are recognised by the
listening port (25 and 587, 143, 110, 21, 3306); on other ports give
`-protocol`, for example `-listen :2525 -protocol smtp`. A silent client on
any other port is taken to be an SSH client. A SQL Server client in strict
mode (TDS 8.0) or a PostgreSQL client using direct TLS starts with a
ClientHello and is reported as plain TLS; with `-protocol mssql` or
`-protocol postgres` the report says it skipped the plain-text exchange.

| Client | Tested with |
| --- | --- |
| TLS clients (protocol detected from the first byte of the ClientHello) | OpenSSL 3.5.9 `s_client` and curl (OpenSSL build): versions, cipher suites, groups (X25519MLKEM768 offered first, with a 1216-byte key share), signature schemes (including ML-DSA), server name, ALPN and extensions all decoded; the report's CBOM validates against CycloneDX 1.6. Go's `crypto/tls` client in the tests. A ClientHello split over several records, GREASE values, and clients without a supported_versions list (only their newest version is known) are tested with hand-built messages |
| TLS clients on Windows (Server 2028 preview): Windows' own TLS through `curl.exe` and PowerShell, and Edge 158 without a window | All offered TLS 1.3 and 1.2, X25519MLKEM768 first with its key share, and ML-DSA signatures. Windows' TLS also offered SecP256r1MLKEM768 and SecP384r1MLKEM1024 (turned on in Windows beforehand) and legacy SHA-1 signatures. Edge sent GREASE and Encrypted Client Hello. The Windows VPN client could not be tried (it would not dial on a machine with the VPN server role) |
| TLS and SSH clients on Windows 11 21H2 (build 22000) | Windows' own TLS (`curl.exe`, PowerShell): TLS 1.0 to 1.3, no post-quantum groups, SHA-1 signatures. Edge 158 on the same machine: TLS 1.2 and 1.3 with X25519MLKEM768. Built-in SSH 9.5: no post-quantum key exchange. Its Remote Desktop offered TLS 1.0 to 1.2 |
| TLS and SSH clients on Windows 11 26H2 (build 26300) | The same as 21H2: Windows' own TLS (`curl.exe`, PowerShell) offers x25519, P-256 and P-384 with no post-quantum group; Edge 158 offers X25519MLKEM768 and Encrypted Client Hello. Windows can be given one ML-KEM group (`Enable-TlsEccCurve -Name SECP256R1_MLKEM768`), which it then offers last, after the classic groups. Built-in SSH 9.5: no post-quantum key exchange. Remote Desktop: TLS 1.0 to 1.3, RSA key transport, SHA-1 signatures, no post-quantum group |
| Browsers and PuTTY on Windows 11 26H2 (listening mode) | Chrome 159 and Firefox 162 (headless) both offered TLS 1.3 and 1.2 with X25519MLKEM768 first and its key share, and Encrypted Client Hello. Chrome mixed in GREASE values (left out of the report) and sent key shares for X25519MLKEM768 and x25519; Firefox sends no GREASE and added a P-256 key share. PuTTY 0.85 offered `sntrup761x25519-sha512`, then `mlkem768x25519-sha256`. Remote Desktop's own client (`mstsc`, run from the logged-on desktop; from an SSH session it sends its request and then waits) made two connections to a listener that refused the first: first offering CredSSP, then, after the refusal, TLS only (security methods 0x1). Both had TLS 1.0 to 1.3, x25519, P-256 and P-384 with no post-quantum group, 20 cipher suites including SHA-1 ones, and extended master secret: the same as Windows' own TLS, so on 26H2 a Remote Desktop connection is not post-quantum unless the groups are switched on. With `Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0` (and the two other ML-KEM groups), `mstsc` offered X25519MLKEM768 first, with its key share, in both connections, and the same machine's Remote Desktop server accepted all three groups |
| Bouncy Castle's TLS (BCJSSE), Java client and server, jars from Maven Central (bctls 1.80 to 1.87, and the FIPS edition bctls-fips 2.1.25 with bc-fips 2.1.3), on Java 27 | Clients with default settings: 1.80 offered x25519, x448, P-256/384/521, three brainpool groups and ffdhe2048/3072/4096, no ML-KEM. 1.81 to 1.85 added X25519MLKEM768 at the end, and 1.86 to 1.86.2 added SecP256r1MLKEM768 and SecP384r1MLKEM1024 too, each time with only an x25519 key share: an OpenSSL 3.5.10 server asked for X25519MLKEM768 with a HelloRetryRequest and got it. 1.87 offered X25519MLKEM768 first with its key share. 1.80 with `-Djdk.tls.namedGroups=MLKEM768,x25519` offered MLKEM768 as 0x0768, a number from before IANA's (0x0201), reported as "MLKEM768 (pre-standard number)" and classified non-compliant. The FIPS edition offered P-256/384/521 and FFDHE only. As servers, scanned by clavesight: 1.80 accepted no ML-KEM group; 1.81 accepted X25519MLKEM768, and 1.86 and 1.87 all three hybrid groups, following the client's order |
| Thunderbird 162.0 on Windows 11 26H2 (listening mode, IMAP and SMTP STARTTLS) | Both protocols were detected and the STARTTLS conversation read (IMAP: CAPABILITY, then STARTTLS; SMTP: EHLO, then STARTTLS). The TLS offer was the same for both: TLS 1.3 and 1.2, X25519MLKEM768 first with its 1,216-byte key share, then x25519, P-256, P-384 and P-521, with a P-256 key share too. It still offers six TLS 1.2 cipher suites with RSA key transport or SHA-1, and SHA-1 signature schemes, so the report lists them as non-compliant. The scan of the same machine finds Thunderbird's `nss3.dll` as NSS 3.134 with ML-KEM |
| Remote Desktop between two Windows machines, end to end (Windows 11 26H2 `mstsc` with the ML-KEM groups switched on, to the Windows Server 2028 preview) | Read from a packet capture: the client offered X25519MLKEM768 first with a 1,216-byte key share, and the server chose X25519MLKEM768 (1,120-byte share) in both the TCP connection and the TLS handshake that Remote Desktop's UDP channel carries inside its own protocol. Both channels were post-quantum. Without the setting on the client, the server chooses x25519 |
| Windows built-in VPN client, IKEv2 (Windows 11 21H2, default settings, port 500) | 18 proposals, every one with 1024-bit Diffie-Hellman only (3DES and SHA-1 among them, AES-GCM too), no post-quantum key exchange; Windows' vendor IDs recognised |
| Windows built-in VPN client, IKEv2 (Windows 11 26H2, default settings, port 500) | The same offer as 21H2: 18 proposals, every one with 1024-bit Diffie-Hellman only (3DES and SHA-1 among them), no post-quantum key exchange |
| SSH clients that send their banner straight away | OpenSSH for Windows 9.5 (no post-quantum key exchange offered). OpenSSH 10.0p2: key exchange (mlkem768x25519-sha256 first), host key algorithms and the client markers (`ext-info-c`, strict key exchange) decoded; CBOM validated. Go's `x/crypto/ssh` client in the tests |
| SSH clients that wait for the server's banner (PuTTY, for example): a client that sends nothing for 2 seconds is taken to be one, and is sent an SSH banner | stand-in client only; PuTTY itself not yet tried |
| STARTTLS: SMTP, IMAP, POP3, FTP | `openssl s_client -starttls` (OpenSSL 3.5.9) and curl 8.14 (`--ssl-reqd`): all eight decoded, X25519MLKEM768 offered first; the SMTP client's CBOM validates against CycloneDX 1.6 |
| STARTTLS: XMPP | `openssl s_client -starttls xmpp` (detected from the stream opening; the domain asked for is recorded) |
| STARTTLS: LDAP | OpenLDAP 2.6 `ldapsearch -ZZ` and `openssl s_client -starttls ldap` |
| STARTTLS: PostgreSQL | psql 18.7 (`sslmode=require`) and `openssl s_client -starttls postgres` |
| STARTTLS: MySQL / MariaDB | MariaDB 11.8 client (`--ssl`) and `openssl s_client -starttls mysql` |
| STARTTLS: SQL Server | Microsoft `sqlcmd` with ODBC Driver 18.7 (from the SQL Server 2025 Linux image): the usual mode (TLS inside TDS 7.x pre-login packets) and strict mode (`-N s`, TLS from the first byte, detected as TLS). Both offered TLS 1.3 and 1.2 and the ALPN name `tds/8.0`, but no post-quantum groups (the image's OpenSSL 3.0 has none) |
| STARTTLS: RDP | FreeRDP 3 (`xfreerdp3 +auth-only`): offered TLS, CredSSP and early user authorisation; clavesight picks CredSSP |
| IKEv2 VPN clients (UDP; `-protocol ike`, or automatic on ports 500 and 4500) | strongSwan 6.0.7 on port 4500 (with the NAT-traversal marker): the default proposals (13 groups, AES-CBC/CTR, Camellia, AEAD ciphers, PRFs, integrity), the key sent (P-256, 64 bytes), RFC 7427 signature hashes and announced features all decoded. A post-quantum proposal (X25519 with optional ML-KEM-768 in additional key exchange round 1, and P-384 with required ML-KEM-1024) decoded, with the intermediate exchange (RFC 9242) announced. The client receives NO_PROPOSAL_CHOSEN and gives up. CBOMs validate against CycloneDX 1.6. strongSwan 6.0.6 (AlmaLinux 10, 2026-12-13): its default proposal's Camellia-CCM (IDs 25 to 27, RFC 5529, all three key lengths) named, where earlier versions of the scanner showed "unknown" |
| IKEv1 VPN clients (Main and Aggressive Mode) | strongSwan 6.0.7 in Aggressive Mode: each transform listed ("AES-CBC 256-bit, SHA2-256, pre-shared key, MODP-2048"), IKEv1 as a whole classified non-compliant, vendor IDs (XAUTH, DPD, fragmentation, NAT-T) named. Main Mode with the scanner's own probe in the tests |

Not supported yet in listening mode: QUIC clients, and DTLS.
Ports 500 and 4500 are below 1024, so listening there needs root (or the
`CAP_NET_BIND_SERVICE` capability); an IKE client set to a different
server port can be read without it, with `-protocol ike`. An IKE client
sends a repeated request when it gets no answer; clavesight answers each
copy but reports the client only once. Clients that need
more of the server's conversation before asking for TLS (for example a
mail client that insists on logging in first) are refused and the report
shows the conversation. Clients using Encrypted Client Hello hide the real
server name and some extensions inside an encrypted inner ClientHello; the
report shows the outer one. SSL 2.0-style hellos from very old clients are
recognised but not decoded.

Points to bear in mind:

- **The client has to be pointed at clavesight,** for example with a
  hosts-file entry, a DNS change in a test network, or the client's own
  settings. Ports below 1024 (443, 22) need administrator rights to listen
  on; a high port such as 8443 does not.
- **One offer, not proof.** The report shows what the client offered in
  that connection. It may offer something else to other servers, or retry
  with older settings after a failure (a retry carrying `TLS_FALLBACK_SCSV`
  is labelled as such).
- **Certificates are not tested.** clavesight sends no certificate, so the
  report says nothing about which certificates the client trusts or how it
  checks them.
- **One client at a time.** Clients are handled in the order they connect;
  others wait a few seconds in the queue. With `-report json` or `-report cbom`, each
  client gets its own JSON document (one line each with `-compact`).

## Should work: TLS from the first byte, but not specifically tested

To the scanner these are ordinary TLS, so they use the same code as the
tested direct-TLS case. Scan them with the default settings, or with
`-protocol tls`.

| Protocol | Usual port |
| --- | --- |
| HTTPS (also DNS over HTTPS, IIS, ADFS, RD Gateway) | 443, 8443 |
| LDAPS / Global Catalog over TLS | 636, 3269 |
| SMTPS / IMAPS / POP3S | 465 / 993 / 995 |
| FTPS (implicit) | 990 |
| DNS over TLS | 853 |
| WinRM over HTTPS | 5986 |
| SIP over TLS | 5061 |
| XMPP over direct TLS | 5223 |
| MQTT, AMQPS, RadSec, Kubernetes API | 8883, 5671, 2083, 6443 |
| Redis, MongoDB (with TLS turned on) | 6379 or 6380, 27017 |
| PostgreSQL 17+ with direct TLS (use `-protocol tls`) | 5432 |

## Not scanned

| Protocol | Why |
| --- | --- |
| DTLS 1.3 certificates | DTLS 1.3's certificate is encrypted, so it is not read (see the DTLS notes in the first table) |
| Listening mode for NNTP, ManageSieve, IRC, LMTP and XMPP server-to-server clients | scanning servers only; a client of one of these is not understood in listening mode |
| Kerberos / PKINIT | not TLS; probing it would need credentials |
| SMB, ordinary SNMP (v1, v2c, v3) | no TLS or certificates to scan |
| SNMP over DTLS (UDP 10161) | scanned as DTLS with `-protocol dtls` (tried against Net-SNMP, see the DTLS row above); SNMP over TLS (TCP) is scanned as TLS |
| WireGuard | deliberately not scanned (see VPNs above) |
| IKE authentication details (certificate or pre-shared key, the server's certificate) | sent encrypted after the first exchange; not visible to the scanner |
| RDP with "RDP security layer" only, PostgreSQL or MySQL/MariaDB with TLS turned off | the server offers no TLS; the report says so clearly |
| SSL 2.0 / 3.0, SSH version 1 | deliberately not tested on servers (a client offering SSL 3.0 is reported and classified non-compliant in listening mode) |

## Caveats

A scan can come back incomplete, and a missing result is not always a "no": see [A scan can be incomplete](README.md#a-scan-can-be-incomplete-and-a-missing-result-is-not-a-no) in the main guide.

- **IKEv1 refusals are not marked.** IKEv1 counts as enabled only if the
  server accepts an offer. One that answers IKEv1 and accepts nothing may
  have it switched off, or may want algorithms clavesight does not offer.
- **OpenSSH refuses repeat scans** (PerSourcePenalties, seen 2026-12-16 with 9.9 on AlmaLinux 10, default settings): after about three scans in quick succession it dropped the host key connections, then answered `Not allowed at this time`. The report says so in both cases, and it recovered after a few minutes.
- **VPN servers limit repeated IKE scans.** strongSwan keeps a few
  unfinished connections per address for about 30 seconds, and ignores the
  address once there are 5. The fifth scan in quick succession got no answer;
  waiting half a minute is enough.
- **Classifications:** every result (TLS, SSH, IKE, Oracle Net and PPTP,
  and the clients in listening mode) is labelled `recommended`, `acceptable` or `non-compliant`, using a
  security policy.
  The built-in policy follows RFC 8996, RFC 8247, RFC 9395, NIST's
  post-quantum standards and common guidance; check it against your
  organisation's crypto standard. To change it without rebuilding, write a policy file
  (`clavesight -write-policy` prints the built-in one) and use `-policy FILE`.
  The built-in policy is a post-quantum one: classical public-key
  cryptography (RSA, ECDSA, elliptic curves, Diffie-Hellman) is non-compliant,
  hybrids with ML-KEM are not, and root CA keys are acceptable.
- **HTTPS redirects:** after scanning a plain TLS server on a usual web port
  (443, 444, 4433, 4443, 8443, 9443 or 10443; `-redirect-check on` makes it on
  any port, `off` never), clavesight
  makes one ordinary `GET /` request. On other ports the report says it was not
  made, except on mail, LDAPS, DNS-over-TLS, syslog, SNMP, MQTT, AMQPS, Redis,
  MongoDB and other ports that do not carry HTTPS, where it says nothing. If the answer sends visitors to
  another server (common with SSL VPN portals, load balancers and web
  front-ends), the report says where, because that server may offer
  different cryptography. Three kinds of redirect are recognised, and the
  report says which it was: an HTTP redirect; a meta refresh tag in the
  page; and a line of JavaScript such as `location.replace("…")`, found by
  reading the page's `<script>` blocks, not running them, so an address
  built up from pieces is missed. With `-follow-redirects` it is scanned too
  and its full report is included (`redirect_scan` in JSON, a banner in the
  text, `protocol:redirect1:<host>:<port>:…` components in the CBOM), but
  only within the scanned domain: `vpn.example.com` may lead to
  `gw2.example.com`, never to another company's server (an identity
  provider, say), which is reported with the command to scan it
  separately. The domain is the registered one by the Public Suffix List, so
  country domains work and the hosting providers on the list are kept apart. At most three redirects in a row are followed,
  and a circle of redirects is scanned once. Redirects to plain HTTP are
  reported, not scanned. Redirects that only happen after logging in (such
  as GlobalProtect's gateway list) cannot be seen. Tested against nginx
  (a TLS 1.3-only portal redirecting to a gateway that also accepts TLS
  1.2, and a chain of a JavaScript redirect then a meta refresh) and in
  the tests with Go's HTTPS server.
- **Many servers and an environment-wide CBOM:** `-targets file` scans a
  list (any of the protocols above; `protocol=`, `sni=`, `site=`, `openvpn-key=`, `timeout=` and
  `redirect-check=` can be set per line; `-targets -` reads stdin). nmap's XML output (`-oX`) is
  turned into such a list by `clavesight nmap-to-list` (open TCP ports and
  UDP 443, 500, 4500 and 1194; ports and services of printers and of
  industrial and medical equipment are commented out for review; tested
  with nmap 7.95), `-save results.jsonl` keeps every report from every run as one
  line each, and `-from results.jsonl -report cbom` builds one CycloneDX CBOM of
  the newest result for each server and client. Tested with a list of
  three nginx servers, an OpenSSH server and an unreachable target, plus a
  client from listening mode; the environment CBOM validates against
  CycloneDX 1.7 (2026-12-12; 1.6 before). Each record says which machine made it (host name plus
  a hashed machine ID, or `-machine name`), so `localhost` scanned on two
  machines counts as two servers, and so do clients seen by listeners on
  two machines; `-site name` (or `site=`) keeps reused private addresses
  at different sites apart, and `-from file -site name` builds one site's
  CBOM. Tested with a local TLS server scanned as two machines and at two
  sites. The machine ID is read on Linux (tested), Windows and macOS (both
  build, but not yet tried on a real machine).
- **TLS session features** (extended master secret, secure
  renegotiation, encrypt-then-MAC, compression, session tickets, OCSP
  stapling; JSON and CBOM only) take one more connection for TLS 1.2 and
  older, which offers DEFLATE compression. Tested 2026-12-12 against a
  local mail server (port 25) and a local RDP server (port 3389), which
  both do encrypt-then-MAC, and www.google.com, which does not (BoringSSL
  never added it); none staple OCSP (Google's certificate no longer names
  an OCSP server); all refuse compression. Go's own server in the tests
  (with a stapled OCSP response and session tickets). A server that
  refuses the offer with DEFLATE has no compression, tickets or
  encrypt-then-MAC in the report.
- **UDP silence:** an IKE server that ignores unknown peers looks the same as
  a closed or filtered port. The report says "no IKEv2 answer" rather than
  guessing which it is.
- **SQL Server and TLS 1.3:** whether TLS 1.3 is offered depends on how TLS is started and on the server. SQL Server 2022 on Linux, with `tlsprotocols = 1.2 1.3`, offers TLS 1.3 even inside TDS 7.x. SQL Server 2025 with its default settings offers TLS 1.3 only in strict mode (TDS 8.0). Microsoft documents TLS 1.3 as needing TDS 8.0, so expect "TLS 1.3: no" in the TDS 7.x part on most servers. Neither Linux image offers post-quantum groups: both ship OpenSSL 3.0, which has no ML-KEM. Also, on Linux, SQL Server's own TLS setting may allow TLS 1.0 and 1.1 while the system's OpenSSL policy refuses them; the scan shows what the server really accepts.
- **SQL Server makes two scans:** both TDS modes are scanned, so a SQL Server scan makes about twice as many connections as other TLS scans. A server that refuses strict mode logs one error 17821 for each strict connection attempt (about five). `-protocol tls` scans strict mode only.
- **Silent servers take 2 seconds longer:** SQL Server, RDP, LDAP and others wait for the client to speak first, so automatic detection waits its full 2 seconds before going by the port number. Give `-protocol NAME` to skip the wait.
- **Late greetings:** auto-detection waits 2 seconds for a server greeting.
  A server that greets later (some mail servers delay on purpose) needs the
  protocol given with `-protocol smtp` or similar.
- **ALPN:** the scanner does not normally send ALPN (the field where a
  client names the application protocol it wants, such as `h2` or `dot`). If
  a server then refuses every handshake, the scan is tried again naming
  common ones, and the report says so. A server wanting an unusual name is
  still refused. Tested with a stand-in only: no real product that needs this
  has been found yet.
- **Busy servers:** mail servers often limit connections per client. The
  scanner waits and retries (1, 2, then 4 seconds) when an SMTP or FTP
  server answers `421` (or MySQL/MariaDB reports "too many connections"),
  so these scans can take several seconds longer.
- **MySQL / MariaDB can block the scanner.** These servers count failed
  connections from each client address and, after `max_connect_errors` of
  them (100 by default) with no successful login in between, refuse that
  address with error 1129 until an administrator runs `FLUSH HOSTS` (or
  `mariadb-admin flush-hosts`). Each scan connection stops part-way, so
  each one counts. A scan makes one connection per supported cipher suite,
  group, curve and signature scheme, plus a few more: about 50 to 80 for
  typical servers (67 for MariaDB 11.4 with TLS 1.2 and 1.3), but more
  than 100 is possible for a server with many cipher suites on TLS 1.0,
  1.1 and 1.2. Tested with the default limit of 100: the first scan
  completed, and **a second scan from the same address was blocked**,
  because the count carries over until someone logs in successfully from
  that address or an administrator clears it. The block also affects
  anything else sharing the address (for example behind NAT). Servers with
  `skip-name-resolve` turned on (as in the official Docker image) never
  block. The scanner stops at the first block and the report says the
  results are incomplete. Before scanning a server more than once, raise
  `max_connect_errors` (for example to 1000), or scan from an address
  that nothing else depends on.
