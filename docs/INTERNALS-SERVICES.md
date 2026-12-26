# How a host scan finds what is in use

A machine can hold many copies of a library, and only some of them matter.
This page explains how `clavesight host` tells which software is in use, how
it connects to the machine's own services, and how it reads their TLS
settings. It is part of [How Clavesight works](INTERNALS.md).

---

## Contents

1. [What is in use, and why two checks are made](#what-is-in-use-and-why-two-checks-are-made)
2. [Connecting to the listening services](#connecting-to-the-listening-services)
3. [Services' TLS settings](#services-tls-settings)
4. [Next](#next)

---

## What is in use, and why two checks are made

A library on the disk may never be used. A report that counted everything
would bury the copy that matters under copies that do not. Each library
and runtime is therefore marked with how it is used, from two separate checks:

| Mark | Meaning |
| --- | --- |
| **listening** | a running program that has it loaded is listening for network connections |
| **running** | a running program has it loaded |
| **linked** (installed software links to it) | nothing running has it loaded, but programs installed on the disk are built to load it |
| **not seen** | neither check found a user |

### The running-programs check

The running programs are listed, with the files each has loaded and the
TCP ports it listens on and the UDP ports it receives on (a UDP socket
connected to nothing, outside the range a client sends from). On Linux this comes from `/proc`, on FreeBSD
from `procstat` and `sockstat`, and on Windows from the system's process
and connection tables. Command lines (`procstat -ac` on FreeBSD) are read for Java programs (below) and for the few options that
[the guide lists](HOST.md), of which only settings about TLS or SSH are kept. Windows protects some
processes even from an administrator: the files they have loaded are not
known, but their names and ports are. A scan without root still lists every
listening port. FreeBSD names the program of each; Linux does not say which
process another user's port belongs to, so it is shown as "unknown program"
and is connected to only if its number is well known.

### The link check

Each program and library found by the disk search is read for the list of
libraries it is built to load: an ELF file's `NEEDED` entries on Linux and
FreeBSD, and a Windows file's import and delay-load import tables. Each
name is then looked for the way the system's loader would look for it, so
the right copy is found. `ldd` is never used, because it can run the
program.

### Why both checks are made

The link check says what a program *could* load if it ran. The
running-programs check says what *is* loaded right now. Neither can stand
in for the other.

1. **Many programs load their crypto library in a way the link check cannot
   see.** The link check reads the list of libraries named in a program's
   file. Some programs instead load a library by name while they run, so it
   never appears in that list. For example, .NET on Linux loads `libssl`
   this way, NSS loads its own cryptographic parts this way, OpenSSL loads
   its providers and engines this way, and so does Python's `ctypes`. A
   running process shows what was actually loaded, however it got there.

2. **A library replaced on disk can still be running.** After an update, a
   program started before it keeps the old copy in memory until it is
   restarted. Only the running-programs check sees that old copy. Run as
   root on Linux, Clavesight reads the copy in memory and judges it on its
   own: it may lack ML-KEM while the file on disk has it.

3. **The link check does not cover everything.** It reads only what the disk
   search reached, so folders left out with `--skip-path`, outside
   `--search-path`, or in caches are not read. Snap and Flatpak packages are
   skipped on purpose, as they carry their own libraries. A running program
   is seen wherever it came from.

4. **"Listening" is the most important answer, and only the running check
   can give it.** A library inside a program that accepts network
   connections is what an outsider can reach, so it is the first to fix.
   Links say nothing about the network.

5. **Cryptography built into a program has no links to follow.** BoringSSL
   in Chrome or Electron apps, Go programs and rustls are part of the
   program itself. The only extra thing that can be said about them is
   whether they are running.

6. **It costs almost nothing.** Reading the running programs takes a
   fraction of a second. Nearly all of a host scan's time goes on the disk
   search.

The running check gives the evidence and the priority. The link check fills
the gap for programs that were not running at the moment of the scan: a
stopped service, a nightly job or a tool someone runs by hand can start at
any time. That is why a library that is not running but is needed by an
installed program **counts as in use**.

### How the marks affect the answer

- The marks raise priority; they are not used to hide things. Every library
  found stays in the report.
- A library marked **not seen** stops counting towards the readiness answer
  only when the scan could see every program (it was run as root or
  administrator) **and** something else for the same protocol is in use.
- "no installed software was found that links to it" is shown only after a search of
  the whole disk, as a partial search could have missed the program.
- Parts that are settings rather than files (the SSH server's settings,
  .NET Framework) are always counted, and so are libraries in containers, as
  programs inside containers are not looked at.

The link check does not see programs that load a library by name, programs
with everything built in, `LD_LIBRARY_PATH`, or Windows side-by-side
assemblies. Those are the cases the running check exists to cover.

---

## Connecting to the listening services

`clavesight host --probe-services` connects to the machine's own services
with the network scanner. Asking a service is the one way to learn what it
accepts that needs no knowledge of its configuration files: it covers
services built on Java, GnuTLS or NSS and ones Clavesight has never heard of,
with their defaults already applied.

The addresses come from the running-programs check: a port open on every
address is reached on the loopback address. Only well-known ports and
programs are connected to, as probes sent to an unknown program could upset
it.

A web server may answer differently by host name. For nginx, Apache, Caddy, HAProxy, Traefik and Envoy,
`serviceconf.WebHosts` reads the names each TLS port answers to, from the
server blocks and virtual hosts (the configuration reader tells each setting
which block it is in), and the probe connects once more for each name. 

Chat (XMPP) domains come from Prosody's and ejabberd's settings in the same way, as the
domain is sent before TLS starts.

The names in the certificates the running services use are added for those
services' ports, which covers proxies whose configuration is not read. On
Windows the host name of each HTTP.sys SNI binding is added too. 

Traefik usually learns its sites from the labels of Docker's containers. They are in the file
that Docker starts each container from (`config.v2.json`), beside variables and labels that can
hold passwords. Only the labels with a router's rule, and `traefik.enable`, are kept as the file
is read. The names are tried on the ports of every Traefik on the machine.

A web server or proxy that was told of its settings file when it started, as with
`nginx -c`, has the names in that file tried as well.

Settings given on a service's command line, as with `postgres -c`, are read as if they
were the last lines of its settings files, since the last value wins. In MySQL, those
saved with `SET PERSIST` still win over them.

A Java program's command line says whether it is Tomcat, Jetty or WildFly (only the
name and home folder are kept), and (on Windows too, through the process's command line, or the service wrapper's settings for Tomcat) Tomcat's server.xml gives its TLS ports and
site names. The settings of Jetty (`start.d`), Tomcat (`server.xml`), WildFly (`standalone.xml`), Spring Boot and Quarkus (`application.properties`; for Keycloak, which runs on Quarkus, also `keycloak.conf`) give the keystore and the password for
it, which opens that keystore for the names in it (the one place a password is
used, and never kept), or a PEM certificate, which needs none.

A running container's services are connected to from inside its own network,
with its names read from its own files. The addresses in that network are the
container's to choose, so a connection made from the machine, to an address the
container shows, could be sent to any other machine. Every scanner therefore
opens its connections through one small package, `internal/util/connect`, by
the way it is given: the ordinary way, or from inside a network namespace. For
the second, a thread enters the namespace, opens the socket there and is then
ended, so that no later connection is made from the container's network by
mistake. A test reads the scanners' code for connections opened any other way.

The
first answer stays in the service's `tls`; an answer that differs is added to
its `sites`, and the readiness parts, table rows and CBOM entries treat each
site as a service of its own. A results file without `sites` reads as before.

A service without post-quantum key exchange is compared with the TLS
libraries its programs have loaded, so that a poor setting is not mistaken
for software that cannot do better. The report stores what each service
accepted, and the readiness answer is worked out from that when a results
file is read.

---

## Services' TLS settings

The host scan also reads the TLS settings of nginx, Apache, PostgreSQL,
MariaDB, MySQL, Postfix, Dovecot, HAProxy, Exim, ProFTPD, vsftpd, OpenLDAP,
OpenVPN, stunnel, lighttpd, Squid, Redis, Valkey, coturn, MongoDB, RabbitMQ, Caddy,
Traefik, Envoy, Prosody, ejabberd, Samba and CUPS from their configuration files. A part of Apache's or ProFTPD's that is
known to be switched off (`<IfDefine>`, or `<IfModule>` for a module that is neither loaded nor in the program) is left out. Exim's file is read line by line as Exim does, with its macros and `.ifdef` parts. Only what rules post-quantum key
exchange out changes an answer. For most of them that takes a setting, as
their default is to use the TLS library's lists. PostgreSQL and MySQL have
defaults of their own that rule it out, so for them the server's version is
read too, from the data folder. The same goes for Postfix before 3.11: its version and its own
lists are strings in its libraries, and are read from there. Its `master.cf` can change a
setting for one port, so each program listed there is judged with the settings it gets, and its tables of TLS rules for single destinations are read. stunnel's
default list is a string in its program, and is read from there. Files that Envoy's settings name
by full path, for listeners, clusters and certificates, are read as well. Envoy's list has
ML-KEM from version 1.40, which its program shows by the name of the switch that came
with it. Its HTTP/3 has ML-KEM from 1.39 and follows no settings, except that from clients from 1.41 on: other names
in the program show both. RabbitMQ uses the TLS library of Erlang, whose folder has its version in its name.
Whether that Erlang was built with ML-KEM is read from its `crypto` library.
RabbitMQ's `advanced.config`, written in Erlang, is read too: a setting there replaces everything
`rabbitmq.conf` says under the same name. An old `rabbitmq.config` hides both.
Prosody's own list is read from its code. Samba's default is a set of GnuTLS's that has no
ML-KEM, and counts for a domain controller only: a file server does not use TLS.
An Exim built with GnuTLS asks for the same kind of set by name unless told otherwise, which its
program's list of libraries shows.

For nginx, Apache, HAProxy, Caddy and lighttpd, each setting is followed to the ports that
use it, by the rules the real programs were seen to keep. One that no port uses is shown with
the reason, and does not count. One in a place that is not understood does count.

A list of cipher suites is worked out by OpenSSL's rules, from a table of the suites of
OpenSSL 1.1.1 to 3.5, and the policy is asked about each as a fallback beside TLS 1.3. The
security level counts (`@SECLEVEL`, or 1 if the list has none), so suites with no
authentication or no encryption are named only at level 0. GnuTLS's priority strings are worked
out by rules checked against GnuTLS 3.6 to 3.8. One that changes only groups or versions
leaves GnuTLS its own suites, and is not judged.

The settings are saved as written and judged when a report is made, so better
rules reach saved results. Connecting and reading complete each other: the
first shows what a running service does, the second names the line to change
and covers a service that is stopped.

In a running container the same files are read as the container sees them, with what is
mounted there. Only the services that run in it count: an image often holds more than
its containers use. Each container's settings are judged on their own.

---

## Next

- [How a host scan works](INTERNALS-HOST.md): what is read on a machine.
- [Services](HOST-SERVICES.md): how to use `--probe-services`, and its limits.
- [How Clavesight works](INTERNALS.md): the ideas behind every scan.
