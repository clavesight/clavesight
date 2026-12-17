# Listening mode: reporting on clients

Listening mode turns the scan round. clavesight waits for clients to
connect and reports what each one offers in its first message: TLS
versions, groups, signature schemes and cipher suites, SSH algorithms
(key exchange, host keys, ciphers, MACs and compression) or IKE
algorithms. The connection is then refused, so the client sees a failed
connection. No data is exchanged and no login is ever accepted.

Point the client (a browser, an SSH client, a mail program, a VPN
client) at the machine running clavesight:

```sh
clavesight -listen :8443                       # one client on port 8443, then stop
clavesight -listen :8443 -count 0              # every client, until Ctrl-C
clavesight -listen 127.0.0.1:2222 -count 3     # three clients, on this machine only
clavesight -listen :2525 -protocol smtp        # a mail client using STARTTLS on an unusual port
sudo clavesight -listen :500                   # an IKE (IPsec VPN) client, over UDP
```

Detection of the client's protocol:

- **Clients that speak first** are detected automatically: TLS, SSH,
  LDAP, RDP, PostgreSQL, SQL Server, XMPP.
- **Clients that wait for a greeting** (SMTP, IMAP, POP3, FTP, MySQL)
  are recognised by the usual port (25 or 587, 143, 110, 21, 3306). On
  any other port, give `-protocol`.
- **IKE clients** are detected on ports 500 and 4500. Elsewhere, use
  `-protocol ike`.

Ports below 1024, such as 443, 22 and 500, need administrator (root)
rights.

Without `-report`, each client gets one summary line. Full reports can be printed as text, Markdown (`-report markdown`), a web page (`-report html`),
JSON (`-report json`, with `-compact` for one line per client) or a CBOM (`-report cbom`).
With `-report html` or `-report markdown` and more than one client, the clients go into one
page or document, with an overview table first (as for a
[list of targets](SERVERS.md#from-a-list)). It is printed after the last client
(`-count 3`), or when Ctrl-C is pressed (any `-count`), with the clients seen
so far:

```sh
clavesight -listen :8443 -count 0 -report html > clients.html   # press Ctrl-C when done
``` Every client is added to the results file
(`clavesight.jsonl` unless `-save` says otherwise), which can label it with a site:

```sh
clavesight -listen :8443 -count 0 -site london
```

Clients saved this way appear in the environment CBOM alongside the
servers.

A client report is laid out like a server's, with the same two lines at
the top, worked out from what the client offers (the server then picks
from that offer):

- **Harvest now, decrypt later** is *protected* when the client offers only
  post-quantum key exchange, *partly protected* when it offers classical
  key exchange (or TLS 1.2) as well, so that a server without post-quantum
  support still gets a classical connection, and *exposed* when it offers
  none. An IKE client counts as protected only if its post-quantum
  (additional) key exchange is required in every proposal, not optional.
- **Post-quantum status** asks whether the client also accepts post-quantum
  certificates (TLS) or host keys (SSH). For IKE it says *not assessed*.

Lists are in the client's order of preference, which a note under each
heading says.
