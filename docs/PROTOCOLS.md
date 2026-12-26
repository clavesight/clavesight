# Supported protocols

This page lists what Clavesight can scan, and how far you can rely on each. If your product is not listed, do try it: a report of how it went is always welcome. To see exactly which
products were tried, and what each test showed, read
[What has been tested](TESTED.md).

## Contents

- [Scanned and tested](#scanned-and-tested)
- [VPNs](#vpns)
- [Should work, not tested](#should-work-not-tested)
- [Listening mode](#listening-mode)
- [Not scanned](#not-scanned)
- [Next](#next)

## Scanned and tested

Each of these has been tried against at least one real product. `--protocol NAME` picks one yourself;
see [when you need to](SERVERS.md#protocols).

| Protocol | NAME | Tried with |
| --- | --- | --- |
| TLS | `tls` | OpenSSL, nginx, Caddy, HAProxy, Java and [others](TESTED.md#web-and-tls-servers) |
| QUIC, HTTP/3 | `quic` | nginx, Caddy, IIS |
| DTLS | `dtls` | libcoap, Net-SNMP, wolfSSL |
| SSH | `ssh` | OpenSSH on Linux and Windows |
| SMTP, IMAP, POP3 | `smtp`, `imap`, `pop3` | Exim, Dovecot |
| LMTP, ManageSieve | `lmtp`, `managesieve` | Dovecot |
| FTP | `ftp` | vsftpd |
| NNTP | `nntp` | INN |
| IRC | `irc` | InspIRCd |
| XMPP | `xmpp`, `xmpp-server` | Prosody |
| LDAP | `ldap` | OpenLDAP, Active Directory |
| PostgreSQL | `postgres` | PostgreSQL 17 |
| MySQL, MariaDB | `mysql` | MariaDB, MySQL 8.4 and 26.7 |
| SQL Server | `mssql` | SQL Server 2022 and 2025 |
| Oracle with TLS | `tls` | Oracle AI Database 26ai |
| Oracle without TLS | `oracle` | Oracle 26ai (detection only) |
| RDP | `rdp` | Windows |
| VNC | `vnc` | TigerVNC, x11vnc, TightVNC, UltraVNC |

## VPNs

| VPN | What you get | Port | NAME |
| --- | --- | --- | --- |
| IKEv2 / IPsec | full scan, including ML-KEM. Tried with strongSwan, Windows, OPNsense, FortiGate | UDP 500, 4500 | `ike` |
| IKEv1, L2TP over IPsec | detected, non-compliant; algorithms not listed | UDP 500, 4500 | `ike` |
| OpenVPN | full TLS scan. Tried with 2.6 and OPNsense | 1194 | `openvpn` |
| SSTP and SSL VPN portals | scanned as TLS (below) | 443 | `tls` |
| SSL VPN data channels (DTLS) | ocserv stays silent before login; others not tried | UDP 443 | `dtls` |
| PPTP | detected, non-compliant: no public-key cryptography | 1723 | `pptp` |
| WireGuard | **not scanned** | UDP 51820 | |

**WireGuard** always uses X25519, so there is nothing to list, and it ignores
anyone who does not know its public key. It is not quantum-safe without a
pre-shared key, which cannot be seen from outside.

### What an IKE scan tells you

IKEv2 adds a post-quantum exchange to a classical one, or uses ML-KEM on its
own. Clavesight offers the server ML-KEM first and classical second, and sees
which one it chooses:

| The server | Key exchange |
| --- | --- |
| requires ML-KEM and does not allow IKEv1 | PQ only |
| chooses ML-KEM when it is offered first, or requires it but still allows IKEv1 | PQ with fallback |
| chooses classical although ML-KEM is offered first | Classical preferred |
| accepts ML-KEM, but its choice could not be seen | Unknown |
| answers other offers, but not those with ML-KEM | Unknown |

Some servers go by their own order and others by the client's. With the second
kind, check your clients too: `clavesight listen` shows what they
[ask for first](LISTENING.md).

A server can have other settings for callers that it knows, such as another
office. The scan sees only those for an unknown caller.

The certificate is *Not checked*, as the scan does not see the key that the server
signs in with. Under the strict policy, the overall answer is then *Unknown*.
Results saved by earlier versions did not record what the server chooses, so scan
again if `clavesight report` says *Unknown*.

### SSL VPN products

Point Clavesight at the portal's address and port. Only the TLS part is seen,
not a separate data channel. Only the FortiGate (FortiOS 8.0.3) has been tried.

| Product | Usual port |
| --- | --- |
| Microsoft SSTP (Routing and Remote Access) | 443 |
| Cisco AnyConnect / Secure Client (ASA, Firepower) | 443 |
| Fortinet FortiGate SSL VPN | 443, 10443 |
| Palo Alto GlobalProtect | 443 |
| Ivanti Connect Secure (formerly Pulse Secure) | 443 |
| Check Point Mobile Access / Remote Access | 443 |
| SonicWall SMA / NetExtender | 443, 4433 |
| Citrix NetScaler Gateway | 443 |
| F5 BIG-IP APM | 443 |
| OpenConnect server (`ocserv`) | 443 |
| SoftEther VPN | 443, 5555, 992 |

Some "SSL VPNs" are OpenVPN underneath: OpenVPN Access Server, Sophos Firewall,
WatchGuard Mobile VPN with SSL, pfSense and OPNsense. Scan them as
[OpenVPN](SERVERS.md#openvpn). Only OPNsense has been tried.

## Should work, not tested

These are ordinary TLS from the first byte, so they use the same code as the
tested TLS scan.

| Protocol | Usual port |
| --- | --- |
| HTTPS, including DNS over HTTPS, IIS, ADFS, RD Gateway | 443, 8443 |
| LDAPS, Global Catalog over TLS | 636, 3269 |
| SMTPS, IMAPS, POP3S | 465, 993, 995 |
| FTPS (implicit) | 990 |
| DNS over TLS | 853 |
| WinRM over HTTPS | 5986 |
| SIP over TLS | 5061 |
| XMPP over direct TLS | 5223 |
| MQTT, AMQPS, RadSec, Kubernetes API | 8883, 5671, 2083, 6443 |
| KMIP (key managers) | 5696 |
| Redis, MongoDB (with TLS on) | 6379 or 6380, 27017 |
| PostgreSQL 17+ with direct TLS (`--protocol tls`) | 5432 |

## Listening mode

[Listening mode](LISTENING.md) reads what clients offer.

| Clients | Tried with |
| --- | --- |
| TLS | OpenSSL, curl, browsers, Thunderbird, Java's Bouncy Castle, Windows |
| SSH | OpenSSH, PuTTY |
| SMTP, IMAP, POP3, FTP | OpenSSL, curl |
| LDAP, PostgreSQL, MySQL, SQL Server, XMPP | their usual client tools |
| XMPP server-to-server | Prosody, OpenSSL |
| LMTP | Postfix, OpenSSL |
| ManageSieve | sieve-connect, OpenSSL |
| IRC | irssi, OpenSSL |
| NNTP | Perl's Net::NNTP, OpenSSL |
| RDP | FreeRDP, Windows |
| IKEv2, IKEv1 | strongSwan, Windows |
| DTLS | OpenSSL, GnuTLS, wolfSSL |
| OpenVPN | OpenVPN 2.7 |
| VNC with TLS (VeNCrypt) | TigerVNC, GTK's viewer |

QUIC clients are not read, nor OpenVPN ones that use `tls-crypt-v2`.

## Not scanned

| What | Why |
| --- | --- |
| WireGuard | see [VPNs](#vpns) |
| Kerberos / PKINIT | not TLS, and probing needs credentials |
| SMB, SNMP v1, v2c and v3 | no TLS or certificates |
| DTLS 1.3 certificates | encrypted |
| IKE authentication (certificate or pre-shared key) | sent encrypted |
| SSL 2.0 and 3.0, SSH version 1 | not tested on servers; a client offering SSL 3.0 is reported |
| RDP, PostgreSQL or MySQL with TLS off | the server offers none, and the report says so |

## Next

- [What has been tested](TESTED.md): versions, settings and results.
- [Scanning servers](SERVERS.md): how to run a scan.
- [Listening mode](LISTENING.md): check your clients.
