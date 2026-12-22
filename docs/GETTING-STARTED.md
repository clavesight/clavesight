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
  Key exchange:          PQ with fallback (X25519MLKEM768; also accepts classical key exchange)
  Certificate:           Classical
  Overall:               Ready

Nothing was saved (--no-save). To see the full report, scan again with --full.
```

Your own scan prints the same three lines, with your server's name in place of
`127.0.0.1 port 8443`.

Every scan is saved to a file called `clavesight.jsonl` in the folder you are
in, and Clavesight prints a short summary. The file is the real result: each
scan adds a line to it, so it becomes a history you can report on later.
Use `--save results.jsonl` to choose another file, or `--no-save` to keep
nothing.

## Reading the results

Do not worry if your first results look bleak: most servers are in the same
position today, and the report says what would change each answer.

The summary has three lines. This one is from a server with no post-quantum key exchange:

```text
example.com port 443 (TLS)
  Key exchange:          No PQ (no post-quantum key exchange)
  Certificate:           Classical
  Overall:               Key exchange not ready
```

"PQ" is short for post-quantum: safe from a future quantum computer. "Classical"
is everything older.

**Key exchange** is how the two sides agree their encryption keys. It matters
most, because traffic recorded today can be decrypted once there is a large
quantum computer. This is called "harvest now, decrypt later".

| Answer | Meaning |
| --- | --- |
| PQ only | the server accepts nothing but post-quantum key exchange |
| PQ with fallback | a client that prefers post-quantum gets it. Others get classical |
| Classical preferred | the server supports post-quantum, but chooses classical first |
| No PQ | it has no post-quantum key exchange |

**Certificate** (for SSH, **Host key**) is what proves who a server is: *PQ*,
*Classical*, or *PQ with fallback* if it has both. A classical one puts no
recorded traffic at risk.

**Overall** puts the two together:

| Answer | Meaning |
| --- | --- |
| Ready | there is nothing to do under the policy in use |
| Certificate not ready | the key exchange is ready, but the policy asks for a post-quantum certificate |
| Key exchange not ready | start here: the key exchange is *No PQ* or *Classical preferred* |

Post-quantum certificates are still rare (as of December 2026), so the standard
policy accepts classical ones. To see what is left for later, add
`--policy strict`.

For the reasons behind them, print the full report by adding `--full`:

```sh
./clavesight example.com 443 --full
```

Below the same three lines, each thing the server accepts is marked
**compliant** or **non-compliant**. A reason after "compliant" says what would be
better. If your organisation has its own standard,
[write a policy for it](POLICIES.md).

For a page that is easier to read and to send to others:

```sh
./clavesight example.com 443 --format html > example.html
```

[This example report](examples/server-report.md) shows a server that gives
post-quantum key exchange to every client that prefers it.

## Scan the machine you are on

This is the step that shows what your own software can do, which a network scan
cannot see. A network scan sees only what a server offers. To see what a machine could
offer, and what it uses as a client, run Clavesight on it:

```sh
./clavesight host --format html > machine.html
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
./clavesight scan --targets servers.txt
```

Then ask which of them are ready, and what needs doing:

```sh
./clavesight report --format html > readiness.html
```

To add machines, carry the program and the results file to each one and run
`./clavesight host`, which adds to `clavesight.jsonl` in the folder you are
in. Every scan adds to the file. A new one made with `sudo` still belongs to
you.

## Next

- [Scanning servers](SERVERS.md): other protocols, lists and nmap.
- [Listening mode](LISTENING.md): which clients cannot use post-quantum yet.
- [Reports and results](REPORTS.md): CBOM, JSON and other formats.
