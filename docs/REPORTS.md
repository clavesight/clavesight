# Reports and results

Clavesight saves what every scan finds, and turns it into reports. This page
helps you choose a format, look after the results file and see which systems
are not ready for post-quantum cryptography (encryption that a quantum computer
cannot break).

## Contents

- [Quick start](#quick-start)
- [Choosing the output](#choosing-the-output)
- [The results file](#the-results-file)
- [Machines and sites](#machines-and-sites)
- [One report from the file](#one-report-from-the-file)
- [Post-quantum readiness report](#post-quantum-readiness-report)
- [Next](#next)

## Quick start

Scan a server:

```sh
clavesight example.com 443
```

Clavesight prints a short summary and saves the full result:

```text
example.com port 443 (TLS)
  Harvest now, decrypt later: exposed (no post-quantum key exchange)
  Certificate:                not post-quantum
  Overall:                    not yet

Saved to clavesight.jsonl. To read the full report:
  clavesight report --name example.com:443
or, as a web page:
  clavesight report --name example.com:443 --format html
```

You can make every report from the results file later, so you never need to scan again for another format.
With `scan --targets` or `listen`, you get one line for each server or client.

## Choosing the output

To also print the full report, add `--full`. For another format than text, add
`--format`, which prints the full report on its own:

| Option | You get | Good for |
| --- | --- | --- |
| `--full` | a readable report | the terminal |
| `--format markdown` | the same report as Markdown | a ticket, wiki or pull request |
| `--format html` | one web page | a browser or an email attachment |
| `--format json` | every detail as [JSON](#the-json-report-facts-and-verdicts) | other programs |
| `--format cbom` | a [CBOM](CBOM.md), a standard list of your cryptography | inventory tools |
| `--compact` | with `json` or `cbom`: one line, not indented | sending to another program |

```sh
clavesight example.com 443 --format html > example.html
clavesight example.com 443 --format cbom > example.cbom.json
```

Reports go to standard output; progress messages and errors to standard error.

On screen, with no `>` or `|`, a web page or Markdown is saved in the current
folder instead, such as `example.com-443.html`. Clavesight never
writes over a file, and only you can read it, as with
[a new results file](#keep-it-private).

**The text report is for reading,** and may change. For scripts and searches,
use [the JSON report in a script](SCRIPTS.md).

### Web pages and Markdown

Both mark each verdict, and keep the word beside the mark:

| Verdict | Web page | Markdown |
| --- | --- | --- |
| recommended or protected | green | ✅ |
| acceptable or partly protected | amber | ⚠️ |
| **non-compliant** or **exposed** | red | ❌ |
| **unclassified** or **unknown** | red | ❓ |

The **report page** (`--format html`) is a single file with no scripts and no links elsewhere, so it
opens without a server or an internet connection. It also helps you talk about
and print results:

- Every section has a number, and every row has a reference that starts with
  it: row 7 of section 4 is 4.7. With several targets, the target's number
  comes first: 2.4.7.
- It prints landscape, in colour, with column names repeated on each page.
- Long paths wrap at their folders, so tables fit the window.

In **Markdown**, everything taken from a server is escaped, so it cannot add
links, images or HTML.

The host report starts with a table of contents in both. With several targets
(`scan --targets`) or clients (`listen --count 0`), you get one document: an overview
first, then each report. See
[Scanning many servers](SERVERS.md#scanning-many-servers).

### The JSON report: facts and verdicts

The JSON report has two layers. `verdicts` is what your
[security policy](POLICIES.md) says. Everything else is what the scan saw.

```json
{
  "target": { "host": "example.com", "port": 443 },
  "tls": { "key_exchange": { "tls13_groups": [ { "name": "X25519MLKEM768" } ] } },
  "verdicts": {
    "policy": { "name": "Clavesight built-in policy", "source": "built-in" },
    "tls": {
      "items": [
        { "part": "tls13_group", "item": "X25519MLKEM768", "classification": "recommended" }
      ],
      "compliant": ["TLS 1.3 key exchange group: X25519MLKEM768 (recommended)"],
      "non_compliant": [],
      "not_covered": []
    }
  }
}
```

For example, list what is non-compliant with [jq](https://jqlang.org):

```sh
clavesight example.com 443 --format json | jq -r '.verdicts.tls.non_compliant[]'
```

**Reading the facts:**

| You see | It means |
| --- | --- |
| a number | a port or a key size |
| `true` or `false` | yes or no |
| `null` | not known, or does not apply. `"bits": null` is a key with no size |
| `[]` | an empty list |
| text left out | there was none |

**Reading the verdicts:**

- Each entry of `items` names the list it judges (`part`, such as
  `cipher_suite`) and the entry in it (`item`: an algorithm, a certificate's
  SHA-256 fingerprint, a file's path). Something not judged has no entry.
- `notes` holds the policy's notes, such as what "quantum-vulnerable" means.
- A server or client has one judgement for each protocol (`verdicts.tls`,
  `verdicts.ssh` and so on). A scan inside it, after a redirect or over QUIC,
  has its own `verdicts`.
- A machine has a single judgement, directly under `verdicts`.
- An SSH server's `authorized_keys` lists every key that can log in, under
  `user_keys`, by user, file, kind and line number. Weak ones have a verdict
  with the part `poor_authorized_key`.

Version 0.4.0 and earlier put each verdict beside its fact. Programs that read
that layout need changing.

### Certificate details

The JSON report and the CBOM keep everything a certificate says, so you can
look later without scanning again. The readable reports leave these out.

In JSON, each certificate has a `details` object:

| Kind | Fields |
| --- | --- |
| identity | version, IP addresses, email addresses, URIs |
| what it may do | key usage, extended key usage, basic constraints (authority or not, path length) |
| where to check it | OCSP servers, issuer certificate addresses, CRL distribution points |
| other | policies, Certificate Transparency timestamps, list of extensions |
| the certificate | the SHA-256 hash of it without its signature, and `der_base64`, the whole certificate |

Certificates in a chain also have their serial number and start date. To read
`der_base64`, decode it with `base64 -d` and run `openssl x509 -inform der
-text`. Keeping it adds one or two kilobytes for each certificate.

A host scan keeps the same for the machine's certificates, their chains, and
trusted roots that are not in the system's own list (such as a private
authority). Listed roots are public, so their details are left out.

### Connection features

For a TLS server, the JSON and CBOM also record features of the connection that
are not algorithms. The readable reports leave them out, and the policy does not
rate them.

| Feature | Why it matters |
| --- | --- |
| Extended master secret | stops the "triple handshake" attack |
| Secure renegotiation | stops an attacker adding data in front of a client's |
| Encrypt-then-MAC | stops padding attacks such as Lucky Thirteen; only for CBC suites |
| Compression | should be `none`: compression inside TLS leaks secrets (CRIME) |
| Session tickets | a stolen or unchanged ticket key undoes forward secrecy |
| OCSP stapling | the server sends proof that its certificate is not revoked |

In JSON they are under `session_features`. A feature that could not be tested
is left out.

All but OCSP stapling are tested with the newest version older than TLS 1.3
that the server accepts, which takes one extra connection. `tested_with` and
`ocsp_tested_with` name the versions used. QUIC and VNC scans record only OCSP
stapling.

## The results file

Every scan adds its result to `clavesight.jsonl` in the current folder. Nothing
already in the file changes, so it keeps your whole history.

| To | Use |
| --- | --- |
| choose another file | `--save results.jsonl` |
| save nothing | `--no-save` |
| send results to another program | `--save -` (results on standard output, summary on standard error) |

Clavesight checks that it can write the file before it starts scanning.

### Keep it private

The file lists your servers, their weaknesses and the software on each machine.
Clavesight makes a **new** file private:

| System | Who can read a new results file |
| --- | --- |
| Linux, FreeBSD, macOS | its owner only (0600); after `sudo` or `doas`, that is you |
| Windows | you, administrators and Windows itself |

It leaves an existing file's owner and permissions alone. FAT and exFAT drives, such as
many USB sticks, have none. Others may be able to read what your shell creates,
such as redirected reports.

### Running as root or administrator

In a folder other people can write to, someone could set a trap under the
results file's name before you scan. So when you run Clavesight with `sudo`, as
root, or as an elevated administrator, it does not add to a file that:

| The file | Why it is refused |
| --- | --- |
| is a link | it could lead to any file on the machine |
| has a second name (a hard link) | the same |
| belongs to another user | they could read your results |

Your own file is fine, including under `sudo` or `doas`. On Windows,
Administrators and Windows itself may own it too.

If Clavesight refuses a file, it says why before it scans. Choose another file
with `--save FILE`, or change the file's owner.

### What is in it

The file is "JSON Lines": one complete JSON record on each line, so jq,
PowerShell's `ConvertFrom-Json` or a text editor can read it. Each record
holds:

- the full facts, without verdicts;
- the record's format number and the Clavesight version that wrote it;
- when it was saved, which machine made it, and the site if you gave one;
- for a target that could not be scanned, the error.

Reports made with `clavesight report` judge every record afresh, with the policy you give
with `--policy FILE` or the built-in one.

| Question | Answer |
| --- | --- |
| What if a write is cut off? | At most the last line is damaged. It is skipped, with a warning. |
| Can one file collect many machines? | Yes. Carry it from machine to machine. |
| Can they write at the same time? | No: lines can mix, and are then skipped. Give each its own file. |
| Can a newer Clavesight read old files? | Yes, from every earlier release. |
| Can an older one read newer files? | As well as it can. From v0.5.0 it warns you; use the newest. |

Version 0.4.0 reading a newer file may say a machine was "scanned by an older
version". The fix is a newer Clavesight, not another scan.

The [results schema](SCHEMA.md) describes every field.

## Machines and sites

A server is normally known by its name (or address) and port. Scanning
`www.example.com 443` from two machines gives one server, and the newer result
wins. TCP and UDP on one port are two servers.

Some names mean different things in different places:

| Name | Kept apart by |
| --- | --- |
| `localhost`, `127.0.0.1`, `::1`, and listening-mode clients | the machine that ran the scan |
| private addresses, names with no dot and `.local` names | the site; without one, the machine that ran the scan |

A report then names the machine, as in `10.0.0.5:443 on laptop1`.

**Name your networks** with `--site NAME`, or `site=NAME` on a line of a targets
file. Scans from every machine at that site are then put together:

```sh
clavesight scan --targets london.txt --site london --save results.jsonl
clavesight scan --targets leeds.txt --site leeds --save results.jsonl
```

Spelling matters: `london` and `ldn` are two sites. To report on one, add
`--site NAME` to a `report` command.

Clavesight tells machines apart by a machine ID from the operating system. It
saves only a short hash of it. Cloned virtual machines can share an ID; give
each its own name with `--machine NAME`.

### Which machine a server runs on

When you have scanned both a server and the machine behind it, the readiness
report and the [CBOM](CBOM.md) show them together. A server's weakness can then
be followed to the machine's software.

- They match by an IP address the machine has, or, for `localhost`, by the
  machine that ran the scan.
- Both results need the same site, or none.
- When several machines have the address, the one that ran the scan is chosen.
  Otherwise there is no match, and the report says why.
- Addresses used inside a machine (such as Docker's `172.17.0.1`) match only
  when the scan ran on that machine.
- A server behind a load balancer or address translation cannot be matched.

## One report from the file

To see the full report of one server, client or machine, add `--name NAME`:

```sh
clavesight report results.jsonl --name www.example.com:443
clavesight report results.jsonl --name web01 --format html > web01.html
```

The name is a server's host or `host:port`, a client's IP address, or a
machine's name or ID. Capitals do not matter, and any format but `csv` works.

If the name fits several results, such as one host on two ports, you get every
report:

| Format | Several reports become |
| --- | --- |
| `text`, `json` | one after another |
| `markdown`, `html` | one page with an overview |
| `cbom` | one CBOM |

A web or Markdown page cannot hold a machine beside other results: use
`--format text`, or narrow the choice with `--site NAME`. If nothing matches, the
error lists what the file holds.

## Post-quantum readiness report

To compare your systems, report on a results file without `--name`:

```sh
clavesight report results.jsonl                                  # text, worst first
clavesight report results.jsonl --format html > readiness.html   # a web page
clavesight report results.jsonl --format csv > readiness.csv     # for a spreadsheet
```

A file with a single result gives that result's full report instead (except as
`json` or `csv`). `markdown` and `json` work too.

The CSV starts with a byte order mark, so Excel reads names that are not plain
ASCII correctly. A program that reads the file may need to skip it.

The report starts by counting the answers:

```text
HARVEST NOW  EXPOSED  PARTLY PROTECTED  UNKNOWN  PROTECTED  TOTAL
Servers      1        1                 0        0          2
Machines     0        0                 0        0          0
Clients      0        0                 0        0          0

OVERALL   NOT YET  UNKNOWN  PQC CAPABLE  PQC SAFE  TOTAL
Servers   2        0        0            0         2
Machines  0        0        0            0         0
Clients   0        0        0            0         0
```

It then lists each server, machine and client, from its newest result, with
its answers and the reason, and any target whose latest scan failed.

**These reports list your weak systems: keep them private.**

### The answers

Each line has the three answers that head that result's own report, so the two
always agree. [Getting started](GETTING-STARTED.md#reading-the-results) explains
them.

| Answer | It is about |
| --- | --- |
| Harvest now, decrypt later | **key exchange**, how two computers agree their encryption keys: whether traffic recorded today could be decrypted later |
| Certificate or host key | what proves who a system is |
| Overall | the two together |

Your security policy plays no part. For key exchange, a post-quantum one means
ML-KEM, or for SSH also sntrup761:

| What | How it is judged |
| --- | --- |
| Server | by what it accepts. A web server's answers cover its QUIC (HTTP/3) service too. Oracle Net without TLS and PPTP are always exposed |
| Machine | by its TLS and SSH software and its VPN settings. Each part that cannot use a post-quantum key exchange is named: what is in use first, then what programs on the disk need |
| Container image | by its software; it has a harvest now answer only |
| Client | by what it offers |

A machine also lists the certificates found on it, and which service uses each.

The answers for a machine's TLS and SSH software are worked out when the file
is read, so an improved rule in a newer Clavesight reaches old scans. Answers
for VPN connections, encrypted volumes and certificates stay as the scan found
them, as do all answers from version 0.4.0 or earlier.

### Every report at once

Add `--full` to have the overview and then the full report of everything in it:

```sh
clavesight report results.jsonl --full --format html > everything.html
```

The overview's rows link to their reports. This page has no search box or
sorting. `--full` works with every format but `csv`.

### Finding your way around

| Format | What to expect |
| --- | --- |
| web page | search, filter by answer or site, and sort by column |
| text, Markdown | a table of servers, clients and images, and a short block for each machine |
| CSV, JSON | every certificate and every Go program |

The text and Markdown reports list only a machine's first five certificates and
three Go programs.

The readiness page (`report` with no `--name` or `--full`) also works without a
server. It is the one page with a script, which sorts and filters its rows.
Every row has a reference: S1 for the first server, M1 for a machine, I1 for an
image and C1 for a client. Lines under a row have their own, such as M1.r3
(third reason) and M1.c2 (second certificate). They stay with their rows when
you sort.

## Next

- [The CBOM](CBOM.md): a standard inventory of everything found.
- [Security policies](POLICIES.md): change what counts as acceptable.
- [Scan this machine](HOST.md): find out why a server is exposed.
