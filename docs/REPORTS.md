# Reports and results

## What a scan prints, and what it keeps

Every scan adds its result to a results file, `clavesight.jsonl` in the
current folder unless `-save` names another. That file is the main output:
it keeps what the scan found, and every report below can be made from it
later. What the scan prints is a short summary, the two lines that head a
full report:

```text
example.com port 443 (TLS)
  Harvest now, decrypt later: exposed (no post-quantum key exchange)
  Post-quantum status:        not yet (no post-quantum key exchange)

Saved to clavesight.jsonl. To read the full report: clavesight -from clavesight.jsonl -target example.com:443 -report text
```

With `-targets` or `-listen` there is one line for each server or client. To
print the full report as well, add `-report FORMAT` (see below); the result is
saved all the same. `-save none` saves nothing, and `-save -` writes the
results to standard output as JSON Lines, for another program to read, with
the summary on standard error.

Scripts that read the text report need `-report text`.

## Choosing the output: text, Markdown, HTML, JSON or CBOM

| Option | Output |
| --- | --- |
| `-report text` | A readable text report, as above. |
| `-report markdown` | The same report as Markdown, to paste into a ticket, a wiki or a pull request. Headings, tables and lists, with everything taken from the server escaped so it cannot add links, images or HTML. Verdicts have a symbol: ✅ recommended or protected, ⚠️ acceptable or partly protected, ❌ **non-compliant** or **exposed**, ❓ **unclassified** or **unknown**. Each line of the compliant and non-compliant findings starts with the symbol of its verdict. The host report starts with a table of contents linking to each section (the links work on GitHub, GitLab and most Markdown viewers). With several targets or clients it is one document, like `-report html` (see below). |
| `-report html` | The same report as one web page, for a browser or an email attachment. A single file with its styles inside, no scripts and no links to anywhere else, so it opens anywhere without a server or internet connection. Verdicts are coloured (green, amber, red), with the word still there, and so are the references of the compliant and non-compliant findings. Every section heading has a number, and every row of a list or table has a reference that starts with it (row 7 of section 4 is 4.7; on a page of several targets, the target's number comes first, as 2.4.7), so that people can talk about one row. The host report's page starts with a table of contents linking to each section. Long paths in a table wrap at their folders, so the table fits the window. Printed, a page comes out landscape, with smaller tables whose column names repeat on each page. Printing keeps the colours. With several targets (`-targets`) or clients (`-listen -count`), it is one page: an overview table first, with each one's two summary lines and a link to its report, then the reports in the list's order (see [Scanning many servers](SERVERS.md#scanning-many-servers)). The [readiness report](#post-quantum-readiness-report)'s web page is different: it has a script of its own, for searching and sorting. |
| `-report json` | The full report as JSON, for other programs to read. |
| `-report cbom` | A CycloneDX 1.7 CBOM: the standard format for an inventory of cryptography. It holds all the cryptography the scan saw, not only what matters for post-quantum readiness, so the same results can answer other questions later. For example, each TLS cipher suite points at its parts (its cipher such as AES-128-GCM, its MAC such as HMAC-SHA-1 or, for GCM, CCM and ChaCha20-Poly1305, its key derivation such as HKDF-SHA-256, and RSA key transport when it uses it), so a question such as "which servers still use 3DES?" can be answered from the CBOM. The CBOM holds facts only: what was found, and each algorithm's strength from published tables (below). The policy's verdicts (acceptable, non-compliant ...) and the post-quantum readiness answers are opinions, so they are in the reports (text, JSON, HTML) and not in the CBOM: a system that reads the CBOM can apply its own policy, and a CBOM made from scans run with different policies is not a mixture of their verdicts. Each algorithm and key also has its registered object identifier (`oid`, such as 2.16.840.1.101.3.4.1.46 for AES-256-GCM) where one names it exactly; where none does (hybrid groups such as X25519MLKEM768, elliptic curve Diffie-Hellman, AES in CTR mode, shortened MACs such as hmac-sha1-96, OpenSSH's own chacha20-poly1305) it is left out rather than guessed. Each public-key algorithm has its strength against a quantum computer (`nistQuantumSecurityLevel`: 0 for RSA, elliptic curves and Diffie-Hellman, which a quantum computer could break, and the NIST category from FIPS 203 and 204 for ML-KEM, ML-DSA and hybrids with them). Each algorithm has its strength against today's computers (`classicalSecurityLevel`, in bits, from NIST SP 800-57 Part 1: 112 for 3DES and RSA 2048, 128 for AES-128, P-256 and ML-KEM-512, 256 for AES-256; a signature takes the weaker of its key and hash, a hybrid key exchange the stronger of its parts) and its family (`algorithmFamily`, such as AES, SHA-2, ECDH, ML-KEM, HMAC or HKDF, from CycloneDX's list). The level is left out where NIST gives none or the algorithm is broken (MD5, SHA-1, RC4) and for MACs and key derivations; the family is left out where CycloneDX's list has none (RSA, hybrid groups). A tool that reads only CycloneDX 1.6 may refuse it: 1.7 renamed the links between components (`relatedCryptographicAssets`) and the curve field (`ellipticCurve`). |
| `-compact` | With `-report json` or `-report cbom`: the JSON on one line instead of indented. |

```sh
clavesight -report text example.com 443 > example.txt
clavesight -report markdown example.com 443 > example.md
clavesight -report html example.com 443 > example.html
clavesight -report json example.com 443 > example.json
clavesight -report cbom example.com 443 > example.cbom.json
```

### The JSON report: facts and verdicts

The JSON report has two layers. Everything outside `verdicts` is what the
scan saw: the algorithms offered, the certificates, the software found.
`verdicts` is what the security policy says about it:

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

In the facts, a port or a key size is a number, and a yes or no is `true` or
`false`. A value the scan could not find out (or that does not apply) is
`null`, which is different from `false` and from `0`: `"administrator": null`
means Clavesight could not tell whether it ran with administrator rights, and
`"bits": null` means a key has no size. A list with nothing in it is `[]`.
Text that is not there is left out.

Each entry of `items` says what it judges: `part` is the list it is in
(`protocol_version`, `cipher_suite`, `tls13_group`, ...) and `item` is its
own identity there (an algorithm's name, a cipher suite's version and name, a
certificate's SHA-256 fingerprint, a file's path). Something the policy did
not judge has no entry. `notes` holds the policy's own notes, such as what
"quantum-vulnerable" means.

A server's or client's report has one judgement for each protocol under
`verdicts` (`tls`, `ssh`, `ike`, ...), and the policy's name beside them. A
scan inside it (after a redirect, or over QUIC) has its own `verdicts`. A
host report has a single judgement, with `items`, `non_compliant`,
`not_covered`, `notes` and the policy's name directly under `verdicts`.

For example, to list what is non-compliant on a server with
[jq](https://jqlang.org):

```sh
clavesight -report json example.com 443 | jq -r '.verdicts.tls.non_compliant[]'
```

Up to version 0.4.0 the JSON gave each item's `classification` and `reason`
beside its facts, with `policy`, `compliant`, `non_compliant` and
`not_covered_by_policy` in each part of the report. Programs that read those
need changing.

`-report` takes `text`, `markdown`, `html`, `json` or `cbom`;
the readiness report (`-from`, below) can also be `csv`. Capitals are
allowed (`-report JSON`).

Reports go to the screen (standard output). Progress messages and errors
go to standard error, so they never end up in a saved report.

**Session features (JSON and CBOM only).** For a TLS server the scan
also records properties of the connection that are not algorithms. They
are not shown in the readable reports and not rated by the policy:

| Feature | Why it matters |
| --- | --- |
| Extended master secret | ties the keys to the whole handshake (stops the "triple handshake" attack) |
| Secure renegotiation | stops an attacker adding their own data in front of a client's |
| Encrypt-then-MAC | for CBC suites, checks data before decrypting it (stops padding attacks such as Lucky Thirteen); left out when the server has no CBC suites |
| Compression | should be `none`: DEFLATE inside TLS leaks secrets (CRIME) |
| Session tickets | convenient for resuming, but a stolen or never-changed ticket key undoes forward secrecy |
| OCSP stapling | the server sends a recent "not revoked" answer with its certificate |

All but OCSP stapling belong to TLS 1.2 and older, and are tested with the
newest of those the server accepts (TLS 1.3 always has the first three,
forbids compression and hides its tickets). This takes one more
connection, which offers DEFLATE compression alongside none, and only
the server's CBC suites when it has any. OCSP stapling comes from the
ordinary connection the scan makes for the certificate, in any version.
In JSON they are under `session_features` (`true`/`false`; a feature
that could not be tested is left out), with `tested_with` and
`ocsp_tested_with` naming the versions. In the CBOM they are properties
(`clavesight:extended-master-secret` and so on, `yes` or `no`) of the
protocol component for that version. For a client in listening mode
they say what its ClientHello asked for (`offered` or `not offered` in
the CBOM), including which compression methods it offered. QUIC and VNC
scans make a single handshake, so they record only OCSP stapling.

---

## The results file and the environment CBOM

### Keeping a history

Every scan adds its report to the end of the results file (`-save`; by default
`clavesight.jsonl`): the facts the scan
found, without the policy's verdicts (`-from` and `-check-policy` judge
every record afresh, with the policy given with `-policy` or the built-in one;
verdicts found in a file written by an older version are ignored). Clavesight checks
the file can be written before it starts scanning.

The file lists every server, its weaknesses and the software on each machine,
so Clavesight keeps a **new** one private:

| System | Who can read a new results file |
| --- | --- |
| Linux, FreeBSD, macOS | its owner only (0600); after `sudo`, that is root |
| Windows | you, administrators and Windows itself |

The permissions of a file that already exists are left alone. A drive
formatted FAT or exFAT, such as many USB sticks, has no permissions at all.
Reports you redirect, and `-save -`, are created by your shell, not by
Clavesight, so others may be able to read them.

```sh
clavesight -targets servers.txt                       # adds to clavesight.jsonl
clavesight -save results.jsonl db.example.com 5432   # or to a file of your choice
```

The file is "JSON Lines": one complete JSON record per line. Each run
adds lines and nothing already in the file is ever changed, so the file
keeps the whole history. Each record holds:

- the full report;
- the record's format (`format`, a number) and the version of Clavesight
  that wrote it (`clavesight_version`);
- when it was saved;
- which machine made it;
- the site, if one was given;
- for targets that could not be scanned, the error.

The format is chosen so that the file is safe to carry around:

- **Damage is limited.** A crash, a full disk or a USB stick pulled out
  mid-write can damage at most the last line. That line is skipped, with
  a warning, when the file is read.
- **One file collects everything.** Carry Clavesight and one results
  file from machine to machine; every machine adds to the same file.
- **Other tools can read it.** Each line is ordinary JSON, so jq,
  PowerShell's `ConvertFrom-Json` or a text editor can read the file
  without Clavesight.
- **Old files stay readable.** A new version of Clavesight reads the files
  every earlier release wrote, and older versions read newer files as well
  as they can. From v0.5.0, if a file was written in a newer format, or
  holds something the version reading it does not know, `-from` says so in
  a warning: use the newest Clavesight to read a file that several versions
  have added to. Version
  0.4.0 reading a newer file cannot answer for a machine: it says the
  machine was "scanned by an older version" and asks for another scan,
  when what is needed is a newer Clavesight to read the file.

Avoid having several machines write to one file on a network share **at
the same time**. Their lines can get mixed up, and a mixed-up line is
skipped when the file is read. Scan from one machine at a time, or give
each machine its own file.

### One CBOM for the whole environment

```sh
clavesight -from clavesight.jsonl -report cbom > environment.cbom.json
```

This builds one CBOM from the **newest** result for each server and
client in the file:

- **Servers and clients:** each one becomes a component.
- **Shared parts:** algorithms and certificates are listed once, however
  many servers use them.
- **Links:** a dependencies section links each server to the protocols
  and algorithms it uses, and each certificate to the one that issued it.
- **Chains completed by host scans:** when a server's chain stops
  without a root (typically a private CA the scanning machine does not
  trust), the CBOM looks for the issuer among the roots the host scans
  in the file found, by issuer name and key identifier (the signature
  is not checked, and the property says so).
  A match links the certificate to that root, and each host to the
  roots that scanned servers' chains lead to. This says which machines
  would trust the server, not that they connect to it.
- **Which machine each server runs on:** where a host scan shows it, the
  server (or client) is linked to the host, so a server's weakness can be
  followed to the machine's libraries. A `clavesight:runs-on` property
  says how it was matched: by an IP address the machine has, or, for
  `localhost`, by the machine it was scanned from. Both results need the
  same `-site`, or none. When several machines have the address, the one
  the scan was run from is chosen, as that is the one it reached;
  otherwise none is, and the property says why. Addresses on networks
  inside a machine (Docker's `172.17.0.1`, libvirt's, Hyper-V's internal
  switches; the host report marks them) link only when the scan was run
  from that machine. A server
  behind a load balancer or address translation cannot be matched. The
  metadata counts the servers linked, for example `2 of 5`.
- **Post-quantum readiness of the hosts:** the metadata counts the hosts
  by their answer, for example `3 hosts: 2 partly, 1 not ready` for TLS,
  and each host carries its own answer and reasons.
- **Failures:** targets whose latest scan failed are listed, so gaps are
  visible.

Older results of the same server stay in the file as history, but are
not used.

### How servers are told apart: machines and sites

A server is normally identified by its name (or address) and port.
TCP and UDP on one port count as two servers, so an OpenVPN server on UDP 443
stays apart from a web server on TCP 443.
Scanning `www.example.com 443` from two machines therefore gives one
server, and the newer result wins. Two situations need more than that.

**Local addresses depend on the machine.** `localhost`, `127.0.0.1` and
`::1` always mean "the machine I'm running on", so `localhost:443`
scanned on two machines is two different servers. Every record saves the
machine's name and a machine ID, and for local addresses the machine is
part of the server's identity. The same applies to every client in
listening mode.

The machine ID comes from the operating system: `/etc/machine-id` on
Linux, the machine GUID on Windows, the hardware UUID on Mac, the host
UUID (`kern.hostuuid`, kept in `/etc/hostid`) on FreeBSD. If none of
those can be read, it comes from a network card's address. Only a short
hash of it is saved, so a CBOM never reveals the real value. Cloned
virtual machines can share an ID; give each one a name with
`-machine lab-vm-3`.

**Private addresses and short names are reused between sites.** `10.0.0.5`
in London and `10.0.0.5` in Leeds are different servers, and so are two
machines each called `web01`. Clavesight cannot tell which network it is on,
so without a site it keeps the results of each scanning machine apart: for
private, link-local and shared (100.64.0.0/10) addresses, names with no dot,
and `.local` names. A report then names the machine, as in
`10.0.0.5:443 on laptop1`.

Name the network with `-site NAME` (or `site=` on a line of a targets file), and
scans from every machine at that site are put together:

```sh
clavesight -site london -targets london.txt -save results.jsonl
clavesight -site leeds  -targets leeds.txt  -save results.jsonl
```

A record with a site is kept apart from records with other sites, or with
none. Upper and lower case are treated the same, but the spelling must
match: `london` and `ldn` count as two sites. To build the CBOM of one
site only:

```sh
clavesight -from results.jsonl -site london -report cbom > london.cbom.json
```

---

## Post-quantum readiness report

To see which systems are not ready for post-quantum cryptography, report
on a results file:

```sh
clavesight -from results.jsonl                                  # text, worst first
clavesight -from results.jsonl -report html > readiness.html    # a web page
clavesight -from results.jsonl -report csv > readiness.csv      # for a spreadsheet
clavesight -from results.jsonl -report markdown > readiness.md  # for a ticket, wiki or pull request
clavesight -from results.jsonl -site london                     # one site only
```

In the web page, every row has a reference (S1 for the first server, M1 for the
first machine, I1 for an image, C1 for a client), and every reason or
certificate listed under a row has its own (M1.r3 is the third reason for M1;
M1.c2 is its second certificate), so that people can talk about one entry.
The references stay with their rows when you sort or filter the table.

To see the full report of a server, client or machine in the file, as a
scan of it would have printed it, add `-target NAME` (not to be
confused with `-targets`, the list of servers to scan):

```sh
clavesight -from results.jsonl -target www.example.com:443               # text
clavesight -from results.jsonl -target web01 -report html > web01.html   # a machine
clavesight -from results.jsonl -target 192.0.2.9 -report cbom            # a client
```

The name is a server's host (or `host:port`), a client's IP address, or a
machine's name or machine ID; case does not matter. Any `-report` but `csv`
works.

If the name fits more than one result, such as one host on two ports, you get
each report. With `-report markdown` or `html` they make one page with an
overview, and with `cbom` one CBOM. A web page or Markdown page cannot hold a
machine beside other results: use `-report text` for those, or narrow the
choice with `-site`. If nothing fits, the error lists what the file holds.

The report is judged afresh with `-policy FILE`, or the built-in policy, like
every `-from` report.

(`-report json` also works.) The report uses the newest result for each server,
machine and client, and lists them as **not ready**, **partly**,
**unknown** or **ready**, with the reason:

- **Servers**: ready if they accept a post-quantum key exchange (ML-KEM,
  or for SSH also sntrup761). Oracle Net without TLS and PPTP never are.
  SQL Server is "partly" if only one of its two modes is.
- **Machines** (from `clavesight host`): the answer for its TLS and SSH
  software and its VPN settings, naming each part that is not ready: what is
  in use (listening first), then what programs on the disk need, before
  what is only on the disk. The answer for TLS and SSH software is worked
  out when the file is read, with the rules of the Clavesight reading it,
  from what the scan found, so a better rule reaches machines without
  scanning them again. (The answers for each VPN connection, encrypted
  volume and certificate are still the scan's own, and so is the whole
  answer of a result saved by version 0.4.0 or earlier.)
- **Clients** (from listening mode): ready if they offer one.
- **Not scanned**: targets whose latest scan failed.

Where it can be told which machine a server runs on, the two are shown
together, so "not ready" can be followed to the old software behind it
(the same matching as in the environment CBOM, below).

**What it takes to fix.** Each machine and container image that is not ready,
or partly, says what it takes ("To fix"; the `fix` column in CSV, `fixes` in
JSON), and the report counts the machines that need only settings changed:

| To fix | Meaning |
| --- | --- |
| settings changes only | The software can do it and is set not to: a crypto policy, a service's configuration, `KexAlgorithms`, a registry setting, a VPN connection without a pre-shared key. A restart, where programs still run a replaced library, counts here too. |
| newer software | The library or program has no post-quantum key exchange, so it needs another version. |
| settings changes and newer software | Some parts need one, some the other. |
| cannot be told | For example a service that was probed and refused ML-KEM although its library has it, with no setting found to explain it. |

Each reason ends with `[needs a settings change]` or `[needs newer
software]` where that is known. Only the software that counts towards the
machine's answer is considered. A "settings changes only" machine may still
need its services restarted, and a change tried before it is relied on.
Servers and clients seen over the network have no "To fix": it cannot be told
from outside, but the machine they run on says, where that is known.

In the text and Markdown reports, servers, clients and container images
are a table each (name, service, post-quantum answer, reason, and the
machine it runs on with that machine's answer); each machine has a short
block of its own: its answers for TLS, SSH, VPN and data at rest, the servers
it runs, why it is not ready, and its certificates. In Markdown the
answers have the same symbols as the verdicts of a scan report (✅ ready,
⚠️ partly, ❌ **not ready**, ❓ **unknown**); on the web page they are
coloured.

"Ready" is about key exchange only, which protects traffic recorded today
from being decrypted later. Certificates and signatures are not
considered in the answers, and your security policy plays no part. For
information, each machine also shows its own certificates (from the host
scan) under it: the machine's certificates answer, and a line for each
certificate with its key and chain answer and the service that uses it,
running or not. These never change a machine's answer or its reasons. The
text and Markdown reports list the first five certificates; the other formats list
them all (`certificates` and `certificate_lines` in CSV and JSON).

The web page is a single file that opens in any browser without a server
or internet connection. You can search it, filter by answer or site, and
sort by clicking a column heading. In the text and Markdown reports a
machine's Go programs are cut short after three; the other formats list them all.

**These reports list your weak systems: treat them as sensitive.**
