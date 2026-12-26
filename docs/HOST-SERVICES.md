# Host scan: services

A machine's libraries show what its services **can** do. A service's own
settings can still switch post-quantum key exchange off. This page helps you find the line in a settings file that holds a service back.

## Contents

- [Quick start](#quick-start)
- [Two ways of checking](#two-ways-of-checking)
- [Connect to the services](#connect-to-the-services)
- [Sites, containers and Java](#sites-containers-and-java)
- [Services' TLS settings](#services-tls-settings)
- [Reading the results](#reading-the-results)
- [Limits](#limits)
- [Next](#next)

## Quick start

```sh
clavesight host --probe-services
clavesight report --name web01 --format html > web01.html
```

The **listening services** table has a row for each service that answered:

| Port | Program | Service | TLS versions | Post-quantum |
| --- | --- | --- | --- | --- |
| 25 | exim | SMTP (STARTTLS) | TLS 1.3 | yes |
| 443 | httpd | HTTPS (TLS) | TLS 1.2, TLS 1.3 | yes |
| 3389 | unknown program | RDP (TLS) | TLS 1.2, TLS 1.3 | yes |

The full table also lists the key exchange groups each accepted. If a service
accepted something the policy does not allow, such as TLS 1.0, a list under the
table says what, and the service is marked "non-compliant" in the software
tables.

## Two ways of checking

| | Reading settings | Connecting (`--probe-services`) |
| --- | --- | --- |
| Happens | always | only when you ask |
| Systems | Linux, FreeBSD | Linux, FreeBSD, Windows |
| Sees | what the settings say | what the service accepts |
| Stopped services | yes | no |

## Connect to the services

With `--probe-services`, Clavesight connects to the services listening on the
machine, from the machine itself. Run it as administrator: otherwise Linux does
not name other users' programs, and those are tried only on well-known ports.

### Before you use it

- **It makes many short connections** to each service. They appear in logs, and
  a tool such as fail2ban could block the machine for them.
- **It is off by default** for that reason.

### What is connected to

Clavesight connects only to ports and programs known to speak TLS: web, mail, directory, database,
file transfer and messaging services, and Windows' Remote Desktop and HTTPS.
Every other port is listed as not checked.

SSH is judged from [its settings](HOST-SSH.md). Services that listen only on
this machine (`127.0.0.1`), and UDP services, are not checked.

### Care with databases

MySQL and MariaDB block an address after many broken-off connections, by
default 100. Two scans can reach that.

| Database | What happens |
| --- | --- |
| on this machine, listening on loopback | checked in full (it never blocks loopback) |
| bound to one network address | left alone |
| port 3306 used by anything else, such as Docker | left alone |

On every other port, Clavesight first connects once and waits up to two seconds
for a greeting. A database behind a proxy, or on an unusual port, greets first
and is then left alone.

## Sites, containers and Java

### Several sites on one port

One web server port can serve many sites, each with its own settings. The
client picks one by sending its name. Clavesight tries the machine's own name,
then the other names it can find:

| Found in | Names used |
| --- | --- |
| nginx, Apache | `server_name`, `ServerName`, `ServerAlias` |
| Caddy, HAProxy | Caddyfile addresses; `ssl_fc_sni` and `req.ssl_sni` rules, and `crt-list` files |
| Traefik, Envoy | `Host()`, `HostSNI()` rules; `server_names` |
| Prosody, ejabberd | the chat domains: `VirtualHost`, `Component`; `hosts` |
| certificates | the names each service's certificate lists |
| Windows | IIS and HTTP.sys bindings that use SNI (server name indication) |

It tries up to ten names a port. A site that answers differently gets its own
row, marked "for *name*", and counts towards the answer. Wildcards, patterns,
variables and IP addresses cannot be sent, and are listed as skipped.

A chat (XMPP) server answers only for its own domains, so it can be checked only when
a domain is found this way. Clavesight checks ports 5222, 5223 and 5269: a chat server
on another port is listed as not checked.

### Services in containers

On Linux, as root, Clavesight checks the services in running containers too,
with their own settings files. They are marked "in *container*".

Their [TLS settings](#services-tls-settings) are read as well, with or without
`--probe-services`, so the report can name the line that holds a service back.

In Kubernetes, Traefik's TLS options can also be `TLSOption` resources, which are
kept in the cluster and not in files. Clavesight does not read them. If a Traefik
there accepts no ML-KEM and no file says why, the report says how to list them.

A container usually has a network of its own. Clavesight connects to its
services from inside that network, not from the machine's own:

- The scan can only reach what the container itself can reach. A container
  cannot point the scan at another machine by showing that machine's address.
- Containers the machine has no route to are checked too, such as Podman's
  without root.
- For a service open on every address, the address shown is `127.0.0.1`: the
  container's own loopback, not the machine's.

Clavesight enters the container's network only. It runs nothing in the
container, and changes nothing there.

Without root, Clavesight cannot enter a container's network, and lists its
services as not checked.

### Java servers

To the system, every Java program is just "java". Clavesight reads the command
line of those that listen, to tell which server it is. It keeps only the kind
of server and its folder, as a command line can hold passwords.

| Server | Ports checked | Settings read for site names |
| --- | --- | --- |
| Tomcat | yes | `server.xml` |
| Jetty | yes | `start.ini`, `start.d/*.ini` |
| WildFly | yes | `standalone.xml` |
| Spring Boot | yes | `application.properties` or `.yml` |
| Quarkus, including Keycloak | yes | `application.properties`, `keycloak.conf` |
| Elasticsearch, OpenSearch | yes | none yet |

Other Java programs, such as Kafka, are not connected to, but they are
listed (see below).

### Java programs in the software tables

Every running Java program has a row in the **Programs** table, not only the
servers above. A Java program has no TLS code of its own: it uses the Java it
runs on. Its row shows that Java's answer and says so, and Clavesight does not
count it again, so three programs on one old Java are one finding, not four.
The Java's own row, in **Runtimes**, names the programs in its IN USE BY
column.

Clavesight names a program the way a person would, using the first of these
that works:

| Name from | Example |
| --- | --- |
| a server it knows (the table above) | Tomcat |
| the product name in the manifest of the program's own jar | Apache Kafka |
| the jar's file name, without its version | payroll-service |
| the class it starts from | com.example.App |

The row's reason says which gave the name, and its PATH column shows the jar.
It never uses the title of a library on the class path: `ant-jsch.jar` is
titled "Apache Ant", which names the library, not the program. Reading other
users' programs needs root, as for every running program.

**Certificate files.** These servers can also take their certificate from a PEM
file, as Keycloak's `https-certificate-file` does. Clavesight reads the site names
in it. No password is needed for that.

**Keystore passwords.** To read the site names in a server's certificates,
Clavesight opens the keystore with the password written in that server's own
settings. It never guesses one. The password stays in memory and is not saved.

A password held in a credential store, a vault, a variable or a scrambled form
(other than Jetty's `OBF:`) is not read, and the keystore stays closed. A
WildFly JKS keystore can still be read, as its certificates need no password.

A Java server behind a proxy usually serves plain HTTP, and that port is
reported as not TLS.

## Services' TLS settings

These are read on Linux and FreeBSD, whether or not the service is running. On Linux,
as root, Clavesight also reads them for the services that run in containers.

| Service | Settings read |
| --- | --- |
| nginx | `ssl_protocols`, `ssl_ecdh_curve`, `ssl_ciphers`, `ssl_conf_command`; for the servers behind it, those after `proxy_`, `grpc_` or `uwsgi_` |
| Apache | `SSLProtocol`, `SSLCipherSuite`, `SSLOpenSSLConfCmd` |
| PostgreSQL | `ssl_ecdh_curve` or `ssl_groups`, `ssl_min_protocol_version`, `ssl_max_protocol_version`, `ssl_ciphers` |
| MariaDB, MySQL | `tls_version`, `tls_kex`, `force_pqc`, `ssl_cipher`, `tls_ciphersuites`; for MySQL's other ports `mysqlx_tls_kex`, `admin_tls_version` and the like; for a replica `replication_tls_kex`; for a replication group `group_replication_tls_kex` and `group_replication_recovery_tls_version` |
| Postfix | `tls_eecdh_auto_curves`, `tls_ffdhe_auto_groups`, and `smtpd_tls_`, `smtp_tls_`, `lmtp_tls_` and `tlsproxy_tls_` with `protocols`, `ciphers` or `exclude_ciphers` (also `mandatory_`), `tls_high_cipherlist`, `tls_medium_cipherlist`, in `main.cf` and `master.cf`; `protocols` in `smtp_tls_policy_maps` |
| Dovecot | `ssl_curve_list`, `ssl_min_protocol`, `ssl_cipher_list`, `ssl_cipher_suites` |
| HAProxy | for its clients, `ssl-default-bind-` options and those on `bind` lines. For the servers behind it, `ssl-default-server-` options and those on `default-server`, `server`, `server-template` and `peer` lines |
| Exim | `tls_eccurve`, `openssl_options`, `tls_require_ciphers`, also in transports |
| ProFTPD | `TLSECDHCurve`, `TLSProtocol`, `TLSCipherSuite` |
| vsftpd | `ssl_ciphers`, `ssl_ciphersuites` and the version switches |
| OpenLDAP | `TLSECName`, `TLSProtocolMin`, `TLSCipherSuite` |
| OpenVPN, servers and clients | `tls-groups`, `tls-version-min`, `tls-version-max`, `tls-cipher`, `tls-ciphersuites` |
| lighttpd | `ssl.openssl.ssl-conf-cmd`, `ssl.cipher-list` |
| Squid | `options`, `tls-dh`, `tls-min-version` and `cipher` on `https_port` lines, and on `http_port` lines with `ssl-bump` |
| Redis, Valkey | `tls-protocols`, `tls-groups`, `tls-ciphers`, `tls-ciphersuites` |
| coturn | `ec-curve-name`, `cipher-list` |
| Caddy | `curves`, `protocols` and `ciphers` in `tls` blocks of the Caddyfile. For the servers behind it, `tls_curves` |
| Traefik | `curvePreferences`, `minVersion`, `maxVersion` and `cipherSuites` of the TLS options, in YAML and TOML. For the servers behind it, the same in `serversTransports` |
| Envoy | `ecdh_curves`, `tls_minimum_protocol_version`, `tls_maximum_protocol_version`, `cipher_suites` and `compliance_policies` of its listeners and clusters; for HTTP/3 see below |
| MongoDB | `net.tls.disabledProtocols`, `opensslCipherConfig`, `opensslCipherSuiteConfig` |
| RabbitMQ | `ssl_options.versions`, `ssl_options.supported_groups`, `ssl.versions` of `management`, `prometheus`, `web_mqtt`, `web_stomp` |
| Prosody | `curveslist`, `protocol`, `options`, `ciphers` and `ciphersuites` in `ssl` tables, and in those of one kind of port, such as `https_ssl` |
| ejabberd | `c2s_protocol_options`, `s2s_protocol_options`, `c2s_ciphers`, `s2s_ciphers`, `protocol_options` and `ciphers` of its listeners |
| Samba, as a domain controller | `tls priority` |
| CUPS, servers and clients | `SSLOptions` |
| stunnel, servers and clients | `curves`, `sslVersion`, `sslVersionMin`, `sslVersionMax`, `ciphers`, `ciphersuites`, and `options` and `config` lines about versions |

A setting that switches TLS 1.3 off, or leaves no ML-KEM group, counts against
the machine. The report names the file and line, and what to change.

Every setting read has a row in the **Settings** table under **TLS**.
Those that count against the machine come first, with the reason and
fix. One that leaves nothing classical, even in TLS 1.2,
says "PQ only", and the rest "no effect seen". A
[weak cipher list](POLICIES.md#cipher-lists-in-services-settings) is named there too.

**Adding an ML-KEM name needs OpenSSL 3.5 or later.** With an older library,
some servers then do not start. Where the fix offers to
remove the line instead, that is the safe choice. Caddy, Traefik and Envoy do not
use OpenSSL: they know the name from Caddy 2.10, Traefik 3.5 and Envoy 1.33.

**Traefik can be told where its settings are when it starts,** as is usual in a
container. Clavesight follows `--configFile`, `--providers.file.directory` and
`--providers.file.filename`, and the variables `TRAEFIK_PROVIDERS_FILE_DIRECTORY`
and `TRAEFIK_PROVIDERS_FILE_FILENAME`. Traefik has to be running, and Clavesight
has to run as root to see another user's.

### Exceptions to know

Without a setting, most servers use their library's own list. These differ:

| Server | What to do |
| --- | --- |
| nginx before 1.23.4 | add `ssl_protocols`, or it may not offer TLS 1.3 (Red Hat's packages do), and `proxy_ssl_protocols` |
| PostgreSQL before 18 | upgrade, then set `ssl_groups` |
| PostgreSQL 18 | set `ssl_groups = 'X25519MLKEM768:SecP256r1MLKEM768:prime256v1'` |
| MySQL 8 and 9 | upgrade to 26.7 or later: they have no setting for this |
| MySQL group replication over XCom | XCom has no ML-KEM. From 26.7, use MySQL's own connections instead: `group_replication_communication_stack = MYSQL` |
| RabbitMQ on Erlang before 28.3, or on one built with OpenSSL before 3.5 | run it on Erlang 29 or later, built with OpenSSL 3.5 or later. RabbitMQ uses Erlang's own TLS library |
| Envoy before 1.40 | upgrade, or from 1.33 set `ecdh_curves: [X25519MLKEM768, X25519, P-256]` |
| Envoy, for the servers behind it | set `tls_maximum_protocol_version: TLSv1_3` in the cluster: before 1.41, its own highest is TLS 1.2 |
| Envoy's HTTP/3 before 1.39 | upgrade: it has no ML-KEM, whatever `ecdh_curves` says. Later releases have it; from 1.41 the settings decide, for clients only |
| Postfix 3.10 | its own list has no ML-KEM. Set `tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1` |
| Postfix before 3.10 | upgrade to 3.11 or later, whose own list has ML-KEM |
| Exim | **never put an ML-KEM name in `tls_eccurve`**: every connection then fails. Remove the line, or set `auto` |
| vsftpd | only switching TLS 1.3 off matters; there is no setting for groups |
| coturn | remove `ec-curve-name`: whatever it says, coturn then uses classical key exchange only |
| Prosody | its own list has no ML-KEM in 13.0. Set `curveslist = { "X25519MLKEM768", "X25519", "P-256", "P-384" }` in the global `ssl` table |
| Samba, as a domain controller | its directory (LDAP) uses GnuTLS's `NORMAL` set, which has no ML-KEM. Set `tls priority = NORMAL:-VERS-SSL3.0:+GROUP-X25519-MLKEM768`, if its GnuTLS is 3.8.8 or later and built with ML-KEM |
| CUPS built with GnuTLS | `SSLOptions NoSystem` leaves the crypto policy for the same `NORMAL` set. Take `NoSystem` out |
| Exim built with GnuTLS (Debian, Ubuntu) | without `tls_require_ciphers` it uses `NORMAL` too. Nothing cures it yet: their GnuTLS has no ML-KEM |
| stunnel | its own list has no ML-KEM in older releases (5.72 has none, 5.82 does). Set `curves = X25519MLKEM768:X25519:P-256` |

In Postfix from 3.6.17, 3.7.13, 3.8.8 and 3.9.2, both lists empty also work.

### Which settings count

- **nginx and Apache: several sites on one port share the key exchange groups of the
  first (default) site.** A group list in any other site does nothing, good or
  bad: set it in the default site or for all. nginx before 1.29.2 also takes
  `ssl_protocols` from the default site only.
- **HAProxy ignores `no-tlsv13` beside `ssl-min-ver`, `ssl-max-ver` or `force-tlsv…`,**
  leaving TLS 1.3 on.
- **lighttpd's `ssl-conf-cmd` for one port replaces the whole list for all ports.**
  Use `+=` to add instead.
- The report says "has no effect" for an unused setting.
- A database open only to its own machine is listed but does not count.
- PostgreSQL counts only with `ssl = on`. Its version needs root.
- **A classical name in `tls_kex` beside MySQL's `force_pqc` leaves MySQL with no TLS at
  all.** A name it does not know, such as `x25519` or `SecP256r1MLKEM768`, does the same.
  `force_pqc` still lets unencrypted connections in: `require_secure_transport = ON`
  stops them.
- MySQL's second port, 33060 (the X Protocol), is open to every address unless
  `mysqlx_bind_address` limits it, **even if `bind_address` is `127.0.0.1`**. If unused,
  close it with `mysqlx = 0`.
- MySQL's settings made with the SQL command `SET PERSIST` win over `my.cnf`. Clavesight
  reads them, with root. Use `RESET PERSIST tls_version`, then restart.
- Settings for the servers behind a proxy count unless all are on this
  machine.
- Postfix counts if it uses TLS to receive **or** to send mail. Where TLS must be used,
  only the `_mandatory_` settings count.
- **For post-quantum only, Postfix 3.10 needs** `tls_ffdhe_auto_groups` empty, and TLS 1.3 alone or `kRSA, kDHE` excluded.
- OpenLDAP with GnuTLS has no setting for groups.

## Reading the results

Each service counts towards the machine's TLS answer. For one that is not
ready, the report names the cause:

| Cause | What to do |
| --- | --- |
| its settings or the service itself | the library can do ML-KEM: check the settings, or upgrade the service |
| the library | upgrade the TLS library it uses |
| unknown | the library was not identified, or several differ |

A Java server's cause is its Java installation's: a version without ML-KEM, or
FIPS mode. Versions and cipher suites are judged by your
[policy](POLICIES.md), and failures are listed under the table.

## Limits

- **A site whose name is not found is not tried.**
- **A service that turns away every known name** is listed as not checked.
- **Settings are matched to ports for nginx, Apache, HAProxy, Caddy and lighttpd only.**
  Elsewhere every setting counts, even an overridden one.
- **Settings files are looked for in their usual places,** which include those of
  Docker's official images. A file elsewhere, named when a service starts, is missed,
  except Traefik's.
- **Envoy's settings from a control plane** (as in a service mesh) are not read.
- **Some sites are not found:** from Traefik's Docker labels, command line or
  Kubernetes resources, Envoy's control plane, HAProxy pattern files (`-f`), Caddy's JSON
  settings, and some one-line or brace-less Caddyfiles.
- **A port open only inside a container** is not checked.

To check a server from another machine, scan it over the network, giving the
site's name with `--sni NAME`.

## Next

- [Scan this machine](HOST.md): run the scan and read the summary.
- [TLS libraries, Java and Windows](HOST-SOFTWARE.md): what services are built
  on.
- [Scanning servers](SERVERS.md): check from the outside.
