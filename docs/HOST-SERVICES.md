# Host scan: services

How `clavesight host` checks the TLS services on a machine: by their settings,
and with `-probe-services` by connecting to them.

## Services' TLS settings

On Linux and FreeBSD the host scan reads the TLS settings of **nginx**,
**Apache**, **PostgreSQL**, **MariaDB**, **MySQL**, **Postfix**, **Dovecot**,
**HAProxy**, **Exim**, **ProFTPD**, **vsftpd** and **OpenLDAP**, if they are installed,
whether or not they are running:

| Service | Settings read |
| --- | --- |
| nginx | `ssl_protocols`, `ssl_ecdh_curve`, `ssl_ciphers`, `ssl_conf_command` |
| Apache | `SSLProtocol`, `SSLCipherSuite`, `SSLOpenSSLConfCmd` |
| PostgreSQL | `ssl_ecdh_curve` or `ssl_groups`, `ssl_min_protocol_version`, `ssl_max_protocol_version`, `ssl_ciphers` |
| MariaDB, MySQL | `tls_version`, `ssl_cipher`, `tls_ciphersuites` |
| Postfix | `tls_eecdh_auto_curves`, `tls_ffdhe_auto_groups`, `smtpd_tls_protocols`, `smtp_tls_protocols` and their `_mandatory_` forms |
| Dovecot | `ssl_curve_list`, `ssl_min_protocol`, `ssl_cipher_list` |
| HAProxy | `ssl-default-bind-curves`, `-ciphers`, `-ciphersuites`, `-options`; on `bind` lines `curves`, `ciphers`, `ciphersuites`, `ssl-min-ver`, `ssl-max-ver`, `no-tlsv13` |
| Exim | `tls_eccurve`, `openssl_options` |
| ProFTPD | `TLSECDHCurve`, `TLSProtocol`, `TLSCipherSuite` |
| vsftpd | `ssl_ciphers`, `ssl_ciphersuites`, and the version switches `ssl_sslv2` to `ssl_tlsv1_3` |
| OpenLDAP | `TLSECName`, `TLSProtocolMin`, `TLSCipherSuite`, in `slapd.conf` or as `olc…` in `cn=config` |

A setting that switches TLS 1.3 off, or leaves no ML-KEM group, counts
towards the machine's TLS answer, with the file, the line and what to change.
The TLS versions a setting switches on are classified by the policy; cipher
lists are shown but not classified.

**Adding an ML-KEM name needs OpenSSL 3.5 or later.** An older library does
not know the name, and some servers then do not start. Where a fix offers to
remove the line instead, that is the safe choice.

A setting that is not there usually leaves the TLS library's own lists, which
have ML-KEM where the library does. This table gives the exceptions, and what
is particular to each server:

| Server | What to know |
| --- | --- |
| nginx before 1.23.4 | With no `ssl_protocols` line it does not offer TLS 1.3. The Red Hat family's packages do, so this is not reported for them. |
| PostgreSQL before 18 | One classical curve by default, and it can be given no more: upgrade, then set `ssl_groups`. |
| PostgreSQL 18 | `ssl_groups` has no ML-KEM group by default: set `ssl_groups = 'X25519MLKEM768:SecP256r1MLKEM768:prime256v1'`. The old name `ssl_ecdh_curve` still works, and is read. |
| MySQL 8 | Classical curves, with no setting for them: use a release that can. |
| Postfix before 3.10 | Its own list is classical, and naming an ML-KEM group does nothing: upgrade to 3.10 or later. From 3.6.17, 3.7.13, 3.8.8 or 3.9.2, setting `tls_eecdh_auto_curves` and `tls_ffdhe_auto_groups` to nothing also works (from Postfix's manual; not tried on those releases). |
| Exim | `tls_eccurve` takes elliptic curve names only. **Do not put an ML-KEM name in it**: tried with 4.100, every TLS connection then fails. Remove the line, or set it to `auto`. |
| vsftpd | No setting for groups; only switching TLS 1.3 off counts. Red Hat's build spells that `ssl_tlsv1_3`, FreeBSD's `ssl_tlsv13` (its manual gives the first), and each does not start with the other. |

**Built with GnuTLS.** Where Exim uses GnuTLS (Debian's does), its settings
above are for OpenSSL only and are not reported; nor is `TLSECName` for such
an OpenLDAP. Their GnuTLS settings are not read.

**Which settings count.** A database that accepts connections from its own
machine only (PostgreSQL's default) is listed but does not count, as that
traffic cannot be recorded on the way. PostgreSQL's settings are listed only
where TLS is on (`ssl = on`), and its version comes from the data folder,
which only root or the database's user can read. Postfix's are listed where
it uses TLS to receive mail or to send it: its group lists serve both, and
mail it sends leaves the machine, so a Postfix that only listens on the
machine itself still counts if it sends with TLS.

**Limits.** Settings are not matched to ports or names: every `server` or
`<VirtualHost>` block counts, and one setting overridden everywhere still
counts. A directive sharing a line with `server {` is not seen, nor are
settings inside Apache's `<IfDefine>` read as conditional. Postfix's settings
for one port (`-o` in `master.cf`) are not read, nor is what HAProxy and nginx
use to connect to the servers behind them, or Exim's settings for outgoing
mail.

## Connecting to the services (`-probe-services`)

The libraries show what a machine's software can do. A service can still
switch post-quantum key exchange off in its own settings, or be a version
that cannot use it. With `-probe-services`, Clavesight also connects to the
services listening on the machine, from the machine itself, and records what
each accepts. It works on Linux, FreeBSD and Windows. Run it as root or
administrator. Without that, every listening port is still listed, but
Linux does not say which program another user's port belongs to. It is shown
as "unknown program", and is connected to only if its port number is a well
known one.

The **listening services** section has a row for each service that answered:
its port, program, TLS versions, TLS 1.3 key exchange groups and whether it
is post-quantum ready. Each service also counts towards the machine's TLS
answer. One with no post-quantum key exchange says what stops it, as far as
the library it uses can tell:

| Cause | What it means |
| --- | --- |
| its settings or the service itself, not the library | The library can do ML-KEM. Look at the service's settings, or for a newer version of the service. |
| the library | The TLS library it uses cannot do ML-KEM here. |
| unknown | The library was not identified, or it has loaded several that differ. |

**Web servers with several sites.** One port can serve many sites, each with
its own TLS settings, and the server picks one by the host name the client
sends. Clavesight first connects as the machine's own name. For nginx,
Apache, Caddy, HAProxy, Traefik and Envoy it then reads the configuration,
finds the names each TLS port answers to (`server_name` in nginx, `ServerName`
and `ServerAlias` in Apache, the site addresses in a Caddyfile, in HAProxy the
names in `ssl_fc_sni` rules and in a `crt-list` file, in Traefik the
`Host()` and `HostSNI()` rules of its routers, and in Envoy the
`server_names` of its filter chains) and connects once for each, up to ten a
port. Traefik and Envoy are read from their YAML, TOML or JSON files without
working out which entry point or listener each name belongs to: every name is
tried on each of their ports, and one that a port does not serve gets the
default answer and is left out. A name whose answer is the same as
the first is left out. One that differs gets a row of its own, marked "for
*name*", and counts towards the machine's TLS answer like any other service.
The names in the certificates that a running service uses (the host names
the certificate lists) are tried on that service's ports too. This covers
proxies whose configuration Clavesight does not read, as long as the certificate files are found. On Windows, the host
names of IIS and other HTTP.sys bindings that use SNI (the "Require Server
Name Indication" setting) are tried as well, even when the certificate is a
wildcard one that does not list them. A binding without SNI has one
certificate for its address and port whatever the name, so there is nothing
more to find.

Some servers turn away any name they have no site for, and give no answer to
a connection without a name that matches. When the first connection is
refused, Clavesight takes the first of the names it knows that is answered as
the port's answer, and compares the others with it.

Names that cannot be sent are skipped: `_`, wildcards, regular expressions,
names made from variables or placeholders and IP addresses. The report lists
what was skipped.

**Services in containers.** On Linux, run as root, the services in running
containers are connected to as well, at the container's own network address
(Docker's bridge, Podman's network as root, a Kubernetes pod's address), and
their configuration files are read as the container sees them. A service in a
container is marked "in *container*" in the table, and its names are read from
its own files and certificates. The cause of a service that is not ready is
not worked out for one in a container, as the libraries and settings compared
are the machine's own. A container that cannot be reached from the machine
(Podman without root, for example) is listed as not checked.

**Java web servers.** A Java program is only "java" to the system, so
Clavesight reads the command line of those that listen, to tell Tomcat, Jetty,
WildFly, Spring Boot, Quarkus, Elasticsearch and
OpenSearch, and keeps only the kind of server and its home folder (the
command line can hold passwords, and is not kept). A recognised server is
connected to on each of its ports, and shows as "java: Tomcat" in the table.
For Tomcat, `conf/server.xml` in its home folder gives the TLS connectors
and the `hostName` of each `SSLHostConfig`, tried as site names. Other Java
programs, such as Kafka or JMX, are not connected to. Spring Boot is told
from a `-jar` file's manifest (its launcher class), looked for as the program
sees it, so a jar in a container is found. On Windows the same is done for
`java.exe` (a jar named by a full path) and for Tomcat's service program
(`tomcat10.exe` and its relatives), whose home folder is read from the
service's settings or taken from where the program is. FreeBSD does the same through `procstat`, again with a full path for a jar. Only the settings of Tomcat, Jetty, WildFly,
Spring Boot and Quarkus are read: the others are connected to on their ports,
but their own settings are not compared yet. Jetty's base folder's
`start.ini` and `start.d/*.ini`, Tomcat's `server.xml`, WildFly's
`standalone.xml`, the `application.properties` or `application.yml` of a
Spring Boot or Quarkus program give the
TLS port, the keystore and the keystore's password (written plainly, or in
Jetty's `OBF:` form), and Clavesight opens that one keystore with that one password to read
the names in its certificates, which it then tries as site names. A WildFly
password kept in a credential store, a vault or a `MASK-` string cannot be
read, and its keystore stays closed unless it is a JKS file, whose
certificates need no password. This is the only place Clavesight uses a password: one
the administrator put in the server's own settings, for the keystore those
settings name, and never one it made up. The password is used in memory and
is not stored in the results, the report or the CBOM. Keycloak runs on Quarkus, so it is shown as Quarkus, and its
`conf/keycloak.conf` is read as well. A password in another
form (`CRYPT:`, `MD5:`), given as `${VARIABLE}` or kept elsewhere leaves the keystore closed. A Java server behind a proxy usually listens for plain
HTTP: that port is reported as not TLS. When a Java server is not ready for post-quantum cryptography, the
reason given is the Java installation's own (a version without ML-KEM in its
TLS code, or FIPS mode), and not the other libraries the program has loaded.

Not read: sites that Traefik gets from Docker labels or Kubernetes
resources, and that Envoy gets from a control plane; HAProxy rules that use
pattern files (`-f`); a Caddyfile for one site written without braces, a whole
site on one line, and Caddy's JSON configuration. Caddy obtains its
certificates by itself, so its Caddyfile is the one place its sites are
named. For a server on another machine, give the name with `-sni NAME`.

TLS versions and cipher suites are classified by the policy, and those that
do not comply are listed under the table. Certificates are judged in their
own section.

**What is connected to.** Only ports and programs Clavesight knows to speak
TLS: web, mail, directory, database, file transfer and messaging services,
and Windows' RDP and HTTPS. Every other listening port is listed as not
checked.

MySQL and MariaDB block an address after 100 broken-off connections by
default, and two scans can be enough to reach that. They are therefore
connected to in full only where they run on this machine and listen on
loopback, which they never block. One bound to a single network address is
left alone, and so is port 3306 when anything else listens there, such as
Docker passing it on to a container.

On every other port, Clavesight first connects once and listens for a greeting.
MySQL and MariaDB speak first, so a database behind a proxy, or on an
unexpected port, shows itself and the port is listed as not checked. That one
connection still counts against the address, but it is one rather than
dozens. A TLS service says nothing first, so Clavesight waits up to two
seconds for each such port.

SSH is left to the SSH server's settings. Services that listen only on
`127.0.0.1` or `::1`, and UDP services, are not checked. Nor, in a running
container, is a port open to the container alone.

A setting that rules ML-KEM out is named after the cause, where Clavesight
reads that service's settings (see [Services' TLS settings](#services-tls-settings)).

**Before using it, know that:**

- A full TLS scan is made of each service, which is many short connections.
  They appear in the services' logs, and a tool that blocks repeated
  connections (fail2ban, for example) could act on them.
- A site whose name is in no configuration or certificate that Clavesight
  reads is not tried, and may be set up differently.
- A service that turns away every name Clavesight knows is listed as not
  checked, with what it said.

## Next

- - [Scan this machine](HOST.md): run the scan and read the summary.
- [TLS libraries, Java and Windows](HOST-SOFTWARE.md): what the services are built on.
