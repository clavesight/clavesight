# Getting started

Clavesight finds the servers, clients and machines that will not be ready for
post-quantum cryptography. This page takes you from a download to a first
answer. The [user guide](README.md) has everything else.

**Only scan what you are allowed to scan.** A scan makes many connections,
which can appear in logs or set off an intrusion detection system.

## 1. Get the program

Download the file for your system from the
[latest release](https://github.com/clavesight/clavesight/releases/latest).
There is nothing to install. [Getting the program](README.md#getting-the-program)
lists the files, and says how to check a download and what to do if Windows or
macOS will not run it.

The commands below are for Linux and FreeBSD. Rename the file to `clavesight`
and make it runnable with `chmod +x clavesight`. On Windows, type
`clavesight.exe` in place of `./clavesight`.

## 2. Scan one server

```sh
./clavesight example.com 443
```

Put your own server's name and port in place of `example.com 443`. Mail,
database, directory, remote desktop, SSH and VPN ports work too: Clavesight
usually works out the protocol itself.

Every scan is saved to a file called `clavesight.jsonl` in the folder you are
in, and Clavesight prints a short summary. The file is the real result: each
scan adds a line to it, so it becomes a history you can report on later.
Use `-save results.jsonl` to choose another file, or `-save none` to keep
nothing.

## 3. Read the answer

The summary has two lines:

```text
example.com port 443 (TLS)
  Harvest now, decrypt later: exposed (no post-quantum key exchange)
  Post-quantum status:        not yet (no post-quantum key exchange)
```

- **Harvest now, decrypt later:** can traffic recorded today be read once
  there is a large quantum computer? *Protected* means the server offers a
  post-quantum key exchange and nothing weaker. *Partly protected* means it
  offers one, but a client can still connect without it. *Exposed* means it
  offers none.
- **Post-quantum status:** the same, taking certificates and host keys into
  account as well. Few servers can be *PQC safe* yet, because public
  certificate authorities do not issue post-quantum certificates.

For the reasons behind them, print the full report by adding `-report text`:

```sh
./clavesight -report text example.com 443
```

Below the same two lines, each thing the server accepts is marked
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

## 4. Scan the machine you are on

A network scan sees only what a server offers. To see what a machine could
offer, and what it uses as a client, run Clavesight on it:

```sh
./clavesight host -report html > machine.html
```

It sees more as root or Administrator (on Linux and FreeBSD, put `sudo` in
front).

It reads libraries, settings, certificates and installed programs, and
changes nothing. It searches the local disks, which can take a few minutes.
See [Scanning this machine](HOST.md).

## 5. Scan many, and get one report

List the servers in a text file, one `name port` on each line:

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

## Where to go next

| To | Read |
| --- | --- |
| scan other protocols, follow redirects, or import an nmap scan | [Scanning servers](SERVERS.md) |
| see which clients still cannot use post-quantum cryptography | [Listening mode](LISTENING.md) |
| produce a CycloneDX CBOM, JSON, Markdown or CSV | [Reports and results](REPORTS.md) |
| check what has been tested, and the known limits | [PROTOCOLS.md](PROTOCOLS.md) |
