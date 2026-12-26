# Scan this machine (`clavesight host`)

A network scan shows what a server offers. `clavesight host` looks inside a
machine: the software that makes encrypted connections, its settings, its
certificates and its disks. It tells you what is ready for post-quantum
cryptography (encryption that a quantum computer cannot break) and what is not.

It runs on Linux, Windows and FreeBSD, and partly on [macOS](#limits). It only reads: apart from writing its results file, it changes nothing on the machine, so you can run it on a live server. It makes no network connections unless
you ask for them with [`--probe-services`](HOST-SERVICES.md).

## Contents

- [The host pages](#the-host-pages)
- [Quick start](#quick-start)
- [Run it as administrator](#run-it-as-administrator)
- [Scan many machines](#scan-many-machines)
- [Choose what is searched](#choose-what-is-searched)
- [Containers](#containers)
- [Reading the results](#reading-the-results)
- [What is in use](#what-is-in-use)
- [Limits](#limits)
- [Settings given to running programs](#settings-given-to-running-programs)
- [See what is running on Windows](#see-what-is-running-on-windows)
- [Reference](#reference)
- [Next](#next)

## The host pages

This page covers running the scan. Five more pages explain what it finds:

| Section of the report | Read |
| --- | --- |
| TLS and SSH software, Java, Windows' own TLS | [TLS libraries, Java and Windows](HOST-SOFTWARE.md) |
| SSH server, client and the keys that can log in | [SSH](HOST-SSH.md) |
| Services' settings, and listening services | [Services](HOST-SERVICES.md) |
| Certificates, trusted authorities and signing keys | [Certificates and keys](HOST-CERTIFICATES.md) |
| VPN, disk encryption and the security chip (TPM) | [VPN and disks](HOST-VPN-DISK.md) |

## Quick start

Copy Clavesight to the machine and run:

```sh
clavesight host
```

It searches the disks, which can take a few minutes, and prints a summary:

```text
web01 (this machine)
  Key exchange:              PQ in some software (TLS partly, SSH partly, VPN none found)
  Certificates and SSH keys: Classical
  PQ readiness:              Key exchange not ready

Saved to clavesight.jsonl. To read the full report:
  clavesight report --name web01
or, as a web page:
  clavesight report --name web01 --format html
```

The full report is in the results file. A web page is the easiest to read:

```sh
clavesight report --name web01 --format html > web01.html
```

This works as an ordinary user, and the summary then says that some things
could not be seen. For a more thorough scan,
[run it as administrator](#run-it-as-administrator).

While it works, Clavesight shows which part of the scan it has reached, how long
that part has taken and, during the disk search, how many files it has looked
at:

```text
Scanning this machine. This can take several minutes.
  Reading libraries and settings...
  Searching the disks... 376624 files, 1m10s
```

These lines go to the error output, so `>` and `|` still receive only your
results. Where the error output is not a screen, as in most scripts and
scheduled jobs, Clavesight leaves them out.

## Run it as administrator

If you can, run it as root or administrator: the answers are more complete. On Linux and FreeBSD, put `sudo` in
front; on Windows, use an administrator prompt. Without those rights the scan
still works, but it sees less:

| Without administrator rights | What you get |
| --- | --- |
| Not every running program is seen | everything found counts, used or not |
| Some settings and users' files cannot be read | the report says which |
| Linux cannot list closed encrypted disks | the disk answer is "unknown" |
| VPN settings are usually closed to you | the VPN answer is "unknown" |

If `sudo` or `doas` creates the results file, it belongs to you, so you can read
it without them. Only you and root can.

## Scan many machines

Run Clavesight on each machine, from a USB stick or a file share. There is
nothing to install.

Use `--site NAME` to say which network a machine is on, and `--save FILE` to
choose where its result goes:

```sh
clavesight host --site london --save web01.jsonl
```

Give each machine its own file. Two machines writing to one file at the same
time can damage lines in it. Join the files afterwards, then ask for the
readiness report, which covers them all:

```sh
cat *.jsonl > ../all.jsonl
clavesight report ../all.jsonl --format html > readiness.html
```

On Windows, use `type *.jsonl > ..\all.jsonl` to join them.

Cloned virtual machines can share a machine ID. Give each its own name with
`--machine NAME`.

## Choose what is searched

Besides the system's own folders, the scan searches every local disk for
software that brings its own cryptography.

| To | Use |
| --- | --- |
| leave folders out, such as a file server's storage | `--skip-path /srv/share,/var/lib/mysql` |
| search only certain folders | `--search-path /opt,/srv` |
| search caches too | `--include-caches` |

On Windows, quote the list: `--skip-path "D:\Shares,E:\Data"`.

**What you leave out is not covered by the answers.** The report lists it, and
notes any folder you named that does not exist. If you give both options,
`--skip-path` wins.

These are left out without being asked:

- **Caches**, such as `.cache` folders, Go's module cache and temporary
  folders. They are copies, not installed software.
- **Folders that are not on a local disk**, such as `/proc`, network shares,
  folders shared into a virtual machine, and removable drives.
- **`C:\Windows.old`**, the previous Windows after an upgrade. Name it with
  `--search-path C:\Windows.old` to search it.
- **Symbolic links**, which are not followed.

## Containers

Docker, Podman, containerd (used by Kubernetes) and Incus files are searched
and labelled with their image or container. Each image also gets its own
answer. "None found" means that no TLS or SSH software was recognised.

An image is judged by the files a container made from it would see. A copy that
a later step of the image's build deleted or replaced does not count, and the report
does not name that image beside it. Its `openssl.cnf` counts
too, if it leaves every connection without ML-KEM or TLS 1.3.

An image of the Red Hat family also has a crypto policy of its own, whatever the
machine's is. RHEL 9's and AlmaLinux 9's images have an OpenSSL that knows ML-KEM and
a policy that does not allow it, so they are not ready. Images that share a library
can have different policies. Each image's answer goes by its own, and in the machine's
table a policy that rules ML-KEM out has its own row.

A policy that was changed in a container is read too, whether the container is running or
stopped. On Linux, as root, Clavesight reads the policy each running container
sees: Podman replaces it on a machine in FIPS mode.

[OpenSSH in images and containers](HOST-SSH.md#images-and-containers) is judged by its
settings there, and the report lists the
[authorities each container trusts](HOST-CERTIFICATES.md#authorities-that-containers-trust).

As administrator, Clavesight also reads running containers'
[certificates](HOST-CERTIFICATES.md), and with `--probe-services` connects to
their [services](HOST-SERVICES.md).

On Linux it also reads the
[settings](#settings-given-to-running-programs) that Go and Java programs, Traefik
and programs that use OpenSSL were given in running containers. A file that a setting
names is the container's own. Several containers can run one image with different
settings. A Go program or a Java then gets the weaker answer, and the report names the
containers that cause it.

| Incus, by state and storage | What happens |
| --- | --- |
| running, or stopped on `dir` or `btrfs` storage | searched where it is |
| stopped, on ZFS storage | mounted read-only, searched, unmounted (whole-machine scans as root; the next scan removes mounts left by one that was killed) |
| stopped on LVM storage, and virtual machines | not seen |
| files the machine cannot reach (some installs) | listed under problems |

To judge a virtual machine or container as a whole system, run Clavesight
inside it.

## Reading the results

### The answers

The report starts with three short answers, then explains each one.

"PQ" is short for post-quantum: safe from a future quantum computer. "Classical"
is everything older.

**Key exchange** is how two computers agree their encryption keys. Without
post-quantum, someone could record this machine's traffic today and decrypt it
with a future quantum computer. A machine has many programs, so the answer
counts them:

| Answer | Meaning |
| --- | --- |
| PQ in all software | all the TLS (web and similar) and SSH software can use post-quantum key exchange, and every VPN connection asks for it first |
| PQ in some software | some can |
| No PQ | none can |

The brackets show the answer for TLS, SSH and VPN, or "none found".

**Certificates and SSH keys** says whether what proves who is who can be
post-quantum: *PQ*, *PQ in some*, *Classical*, *None found* or *Unknown*. It covers
the machine's own certificates, and [its SSH servers' keys](HOST-SSH.md#does-a-key-change-the-answer).

**PQ readiness** combines the two, under your [security policy](POLICIES.md):

| Answer | Meaning |
| --- | --- |
| Ready | all software is ready, and the policy accepts the certificates and SSH keys. It means able to use post-quantum, not that classical is refused |
| Certificate not ready | the software is ready, but the policy asks for post-quantum certificates and SSH keys, as `--policy strict` does |
| Key exchange not ready | some software is not ready. The full report names it |

### The full report

Each section starts with a sentence saying what it covers. Verdicts from your
[security policy](POLICIES.md) appear beside each finding.

The report has a section for each kind of finding. [The host pages](#the-host-pages)
explain each one.

The report starts with the machine's name and ID, operating system,
addresses, and whether FIPS mode (a US government security setting) is on.

## What is in use

A library on a disk is not always a library in use. The scan looks at the
programs running at the time, and at which of them accept connections from
other machines:

| The report says | It means |
| --- | --- |
| program names, "listening on ..." | a program other machines can reach is using it |
| program names with ports in brackets, such as nginx (80, 443) | the same, in the web page: each program shows the ports it listens on (results saved by older versions give the ports of all the programs together) |
| program names | running programs are using it |
| no running program uses it, but installed software links to it: ... | nothing is using it now, but the software named is built to load it |
| no running program uses it, and no installed software was found that links to it | nothing found uses it |
| no running program uses it, and the disk was not fully searched, so installed software may link to it | the search was limited to some folders |
| no running program was seen using it; ... | the same, but the scan could not see every program (it was not run as root) |
| Not running, but set to start; or not set to start | the same, for [an SSH server](HOST-SSH.md#is-the-server-in-use). It still counts |
| Not running, or not seen running | the same, for a program or a setting rather than a library |

When you run as administrator, software that nothing runs or needs does not
count towards the TLS or SSH answer. An old library left on the disk then does
not turn a ready machine into "partly".

A library that a program on the disk needs still counts, as that program can
start at any time. SSH server settings and .NET always count.

On Linux, a library that was updated while programs still use the old copy is
listed with the programs to **restart**.

### Unused may not mean unused

Running programs show what Clavesight saw happening. "Installed software that
does" is different: Clavesight works it out from the files on the disk, without
running anything.

That can go wrong for an application that brings its own libraries and loads
them in its own way. Its copy may look unused when it is not, or Clavesight may
credit the system's copy instead. A copy that looks unused does not count
towards the answer, and a machine can then look more ready than it is.

**Do not delete or ignore a library only because nothing appears to use it.** To
check, start the application and scan again: the report then shows what it has
loaded.

## Limits

- **It is a snapshot.** A nightly job may not be running when you scan.
- **Some use is not seen:** libraries a program opens by name while running,
  and programs with their cryptography built in.
- **"What is in use" does not look at programs in containers.** Files in
  container images always count.
- **Stopped containers and virtual machines are only partly covered.** See
  [containers](#containers).
- **On macOS, libraries, packages and running programs are not read.** The TLS
  that macOS brings is judged by the version of macOS: Mac apps offer
  post-quantum key exchange from macOS 26, and its `curl` and `openssl` do not.
  Certificates in the keychain are not read either.
- **A large machine may scan more slowly.** A scan asks Go, the language
  Clavesight is written in, to keep its memory under 256 MiB. It can use more
  when it needs to, but then spends more time freeing memory. To raise the
  figure, set `GOMEMLIMIT`, for example `GOMEMLIMIT=1GiB clavesight host`.

## See what is running on Windows

Clavesight looks at the running programs to tell which software is in use.
Windows shows an administrator the system's own programs only if the **debug
privilege** is switched on. That depends on how you start Clavesight:

| Started from | Debug privilege |
| --- | --- |
| PowerShell, run as administrator | on |
| Command Prompt, run as administrator | usually off |
| SSH, as an administrator | usually on |
| a scheduled task that runs Clavesight itself | usually off |

When it is off, the report says how many processes it could not read, and
counts all the software it found. To switch the privilege on for the scan:

```bat
clavesight host --debug-privilege
```

You need to run as administrator. Started from PowerShell, Clavesight has it already. Security software may take note of a program
that switches this privilege on, which is why Clavesight waits for you to ask.

## Settings given to running programs

A program can be started with settings that override the files on disk.
Clavesight reads these:

| Software | Setting |
| --- | --- |
| Go programs | `GODEBUG`, and `GOLANG_FIPS` for those built with Red Hat's Go |
| Java | `-Djdk.tls.namedGroups`, `-Djdk.tls.client.protocols`, `-Djdk.tls.server.protocols` and `-Djava.security.properties` |
| Programs that use OpenSSL | `OPENSSL_CONF`, `OPENSSL_CONF_INCLUDE` |
| Programs that use GnuTLS | `GNUTLS_SYSTEM_PRIORITY_FILE` |
| NetBird | `NB_ENABLE_PQ_MLKEM` |
| Node.js | `--tls-max-v1.2`, `--openssl-config` and `--openssl-shared-config`, also in `NODE_OPTIONS` |
| Traefik | `--configFile`; `--providers.file.directory` and `--providers.file.filename`, or their `TRAEFIK_` variables; `--serversTransport` options about TLS; `XDG_CONFIG_HOME` and `HOME`, to find its settings file |
| nginx, Apache, HAProxy, Envoy, Caddy, Mosquitto and the OpenSSH server | the settings files named by `nginx -c`, `httpd -f`, `haproxy -f`, `envoy -c`, `caddy --config`, `mosquitto -c` and `sshd -f`; `XDG_CONFIG_HOME` and `HOME`, for `caddy --resume` |
| Redis, Valkey and stunnel | the settings file, as in `redis-server FILE` |
| PostgreSQL, MySQL, MariaDB, Redis, Valkey, Envoy and the OpenSSH server | TLS or SSH options, such as `postgres -c` and `sshd -o` |
| Apache and Exim | the names defined with `-D` |

Running containers are covered too, except for NetBird. Nothing else is kept. Reading other users'
programs needs root or administrator. Programs that are not running are left out, as are Java's
`@options.txt` files.

An OpenSSL configuration file (`openssl.cnf`, or one named by `OPENSSL_CONF`)
that leaves every connection without ML-KEM or TLS 1.3 (`Groups`, `MaxProtocol`
or `Protocol`) counts against the TLS answer. A program can still set its own.
For a container image or a stopped container, Clavesight goes by the `OPENSSL_CONF` set in it.
Most builds of Node.js read only the part of such a file that `nodejs_conf` names, and
Clavesight judges them by that part.
Clavesight also reads the files it includes, such as those in Ubuntu's
`/etc/ssl/openssl.conf.d`, and names the one with the setting.

A file named by `GNUTLS_SYSTEM_PRIORITY_FILE` takes the place of GnuTLS's own. It counts
against the TLS answer if it does not ask for ML-KEM, or switches TLS 1.3 off.

## Reference

| Option | What it does |
| --- | --- |
| `--full` | print the full report, not only the summary |
| `--format FORMAT` | the report's format: `text`, `markdown`, `html`, `json` or `cbom` (a [CBOM](CBOM.md), a standard list of your cryptography). Any but `text` prints the full report |
| `--compact` | with `json` or `cbom`: no indentation |
| `--save FILE` | the results file (default `clavesight.jsonl`) |
| `--no-save` | save nothing |
| `--site NAME` | the network the machine is on |
| `--machine NAME` | the name to give the machine |
| `--policy FILE` | judge with your own policy |
| `--probe-services` | also connect to the [listening services](HOST-SERVICES.md) |
| `--skip-path FOLDERS` | do not search these |
| `--search-path FOLDERS` | search only these, which must exist |
| `--include-caches` | search caches too |
| `--debug-privilege` | Windows: [see more of what is running](#see-what-is-running-on-windows) |

Results name this machine's users, paths and weak points. Store them with the
same care as other security records. Clavesight does not record passwords or
private keys.

## Next

- [Reports and results](REPORTS.md): formats and the readiness report.
- [Services](HOST-SERVICES.md): check what your servers really accept.
- [Security policies](POLICIES.md): choose or write the standard to judge by.
