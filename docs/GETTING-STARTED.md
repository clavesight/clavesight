# Getting started

Clavesight finds the servers, clients and machines that will not be ready for
post-quantum cryptography: encryption that a quantum computer cannot break.
This page takes you from a download to a first answer, and you do not need to
know any cryptography to follow it. The [user guide](README.md) has everything
else.

**Only scan what you are allowed to scan.** A scan makes many connections,
which can appear in logs or set off an intrusion detection system.

## Get the program

You need one file, and it takes a minute to get. Download the file for your system from the
[latest release](https://github.com/clavesight/clavesight/releases/latest).
There is nothing to install. [Getting the program](README.md#getting-the-program)
lists the files, and says how to check a download and what to do if Windows or
macOS will not run it.

The commands below are for Linux and FreeBSD. Rename the file to `clavesight`
and make it runnable with `chmod +x clavesight`. On Windows, type
`clavesight.exe` in place of `./clavesight`.

## Quick start

Scan one server:

```sh
./clavesight example.com 443
```

Put your own server's name and port in place of `example.com 443`. Mail,
database, directory, remote desktop, SSH and VPN ports work too: Clavesight
usually works out the protocol itself. This is the summary from a real scan of
a test server on the same computer (`openssl s_server`, a TLS server with an
ordinary certificate):

```text
127.0.0.1 port 8443 (HTTPS (TLS))
  Harvest now, decrypt later: partly protected (offers X25519MLKEM768; still accepts older key exchange)
  Certificate:                not post-quantum
  Overall:                    not yet

Nothing was saved (-save none). To see the full report, scan again with -report text.
```

Your own scan prints the same three lines, with your server's name in place of
`127.0.0.1 port 8443`.

Every scan is saved to a file called `clavesight.jsonl` in the folder you are
in, and Clavesight prints a short summary. The file is the real result: each
scan adds a line to it, so it becomes a history you can report on later.
Use `-save results.jsonl` to choose another file, or `-save none` to keep
nothing.

## Reading the results

Do not worry if your first results look bleak: most servers are in the same
position today, and the report says what would change each answer.

The summary has three lines. This one is from a server with no post-quantum key exchange:

```text
example.com port 443 (TLS)
  Harvest now, decrypt later: exposed (no post-quantum key exchange)
  Certificate:                not post-quantum
  Overall:                    not yet
```

**Harvest now, decrypt later:** can traffic recorded today be read once there
is a large quantum computer?

| Answer | Meaning |
| --- | --- |
| protected | the server accepts only post-quantum key exchange |
| partly protected | it accepts it, but a client can still connect without |
| exposed | it accepts none |

**Certificate** (for SSH, **Host key**) is what proves who a server is:
*post-quantum*, *not post-quantum*, or *post-quantum and older* if it has both.

**Overall** puts the two together. Post-quantum certificates are still rare (as
of December 2026), so few servers can be *PQC safe* yet. (*PQC safe* is the
report's short name for a server that uses post-quantum cryptography in every
part.)

For the reasons behind them, print the full report by adding `-report text`:

```sh
./clavesight -report text example.com 443
```

Below the same three lines, each thing the server accepts is marked
**recommended**, **acceptable** or **non-compliant**, with the reason. The
built-in policy judges RSA and elliptic curves as non-compliant, because a
quantum computer breaks them. If that is too strict for you,
[change the policy](POLICIES.md).

For a page that is easier to read and to send to others:

```sh
./clavesight -report html example.com 443 > example.html
```

[This example report](examples/server-report.md) shows a server that is partly
protected.

## Scan the machine you are on

This is the step that shows what your own software can do, which a network scan
cannot see. A network scan sees only what a server offers. To see what a machine could
offer, and what it uses as a client, run Clavesight on it:

```sh
./clavesight host -report html > machine.html
```

It sees more as root or Administrator (on Linux and FreeBSD, put `sudo` in
front).

It reads libraries, settings, certificates and installed programs, and
changes nothing. It searches the local disks, which can take a few minutes.
See [Scanning this machine](HOST.md).

## Scan many, and get one report

Once you have one answer, a list of servers gives you the whole picture. List the servers in a text file, one `name port` on each line:

```text
www.example.com 443
mail.example.com 25
192.0.2.10 22
```

Scan them. Each result is added to `clavesight.jsonl`, and you get one line
for each server:

```sh
./clavesight -targets servers.txt
```

Then ask which of them are ready, and what needs doing:

```sh
./clavesight -from clavesight.jsonl -report html > readiness.html
```

To add machines, carry the program and the results file to each one and run
`./clavesight host`, which adds to `clavesight.jsonl` in the folder you are
in. Every scan adds to the file. If `sudo` creates a new one, you need `sudo`
to read it.

## Next

- [Scanning servers](SERVERS.md): other protocols, lists and nmap.
- [Listening mode](LISTENING.md): which clients cannot use post-quantum yet.
- [Reports and results](REPORTS.md): CBOM, JSON and other formats.
