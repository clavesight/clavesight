# How Clavesight works

This document explains what Clavesight looks at, how it finds it, and why
it does it that way. It is for readers who want to trust (or question) a
report, not only read it. How to run the program is in the
[user guide](README.md); which products it has been tried against is in
[TESTED.md](TESTED.md).

This page covers the ideas behind every scan, and how results are kept. Three
more pages explain each kind of scan:

| Page | What it explains |
| --- | --- |
| [How a network scan works](INTERNALS-NETWORK.md) | how servers are scanned over the network, and how listening mode reads clients |
| [How a host scan works](INTERNALS-HOST.md) | what `clavesight host` reads on a machine, and how |
| [How a host scan finds what is in use](INTERNALS-SERVICES.md) | which software is in use, connecting to the machine's services, and their TLS settings |

---

## Contents

1. [The ideas behind every scan](#the-ideas-behind-every-scan)
2. [Facts, policy and readiness](#facts-policy-and-readiness)
3. [Results, history and the CBOM](#results-history-and-the-cbom)
4. [What Clavesight does not do](#what-clavesight-does-not-do)
5. [How Clavesight is tested](#how-clavesight-is-tested)
6. [Next](#next)

---

## The ideas behind every scan

- **Look, never change.** Clavesight never logs in to a server, never
  completes a login, and changes nothing on the machine it scans. It
  installs nothing and writes only the files you ask for.
- **Never run what it finds.** On a machine, programs such as `java`,
  `openssl`, `sshd` or `node` are only read as files, never started. The
  only programs it runs are fixed system tools, from fixed system folders,
  never found through `PATH`: the package managers; `zfs`, to list
  encrypted datasets and, on Linux, those of stopped containers; `procstat`, `sockstat` and `devinfo`
  on FreeBSD; `ioreg` on macOS; and PowerShell on Windows, to ask about
  BitLocker.
- **Few connections.** Some servers block a client that opens too many
  part-finished connections (MySQL and MariaDB after 100, some VNC servers
  after 5). A network scan normally makes 50 to 80 connections, and fewer
  where a protocol allows.
- **A problem goes into the report; it does not stop the scan.** A file
  that cannot be read, a server that stops answering or a missing right is
  recorded as a problem or a note, and the rest of the scan carries on. So
  is a fault in Clavesight itself while it reads one server, client, file or
  part of a machine, so that nobody can stop a scan by planting a file that
  trips it up. (A few faults, such as running out of memory, still stop the
  program.)
- **One program file.** There is no database, no helper program and
  nothing to install, so the same file can be carried from machine to
  machine.

---

## Facts, policy and readiness

Every report is built in three layers, kept apart on purpose:

1. **Facts.** The scanners record only what they saw: "this server accepts
   the X25519MLKEM768 group", "this is OpenSSL 3.0.7 in this file, from
   this package".
2. **Policy.** A policy file (JSON) gives each fact a classification:
   *compliant*, *compliant but not preferred* or *non-compliant*. Rules change
   more often than code, so they live in a file you can edit
   (`clavesight policy write` prints a built-in one).
3. **Readiness.** The yes / partly / no answer to "is this ready for
   post-quantum cryptography?" is worked out from the **facts**, by
   Clavesight's own rules. A policy can say that classical certificates are
   accepted or refused, and which algorithms not to trust. It can never make
   classical key exchange count as ready.

There are two judges on purpose, because they answer different questions:

| | The policy | Readiness |
|---|---|---|
| Asks | do *you* allow this? | can this be broken by a quantum computer? |
| The rules are | yours, in a file you can edit | Clavesight's own; your file can take algorithms away, and say whether classical certificates are accepted |
| Changes when | your organisation's standard does | what is known about cryptography or a product does |
| Gives | a verdict on every item | the summary at the top of a report, and the readiness report |

A policy can allow X25519 until your migration, and its findings are then
compliant. Traffic to the server can still be recorded now and decrypted later,
and the summary still says **No PQ**.

### Two built-in policies, and no more

Each built-in policy answers one question:

| Policy | The question |
| --- | --- |
| `standard` | is this as good as a well-run public system can be today? |
| `strict` | is this ready for the next step, which not everyone can take yet? |

Both ask the same of key exchange: does a client that prefers post-quantum get
it? A server that keeps classical for the other clients has done its part. One
that chooses classical first has not.

A rule moves from `strict` to `standard` once every public system can follow it.
Classical certificates are the first example: post-quantum ones cannot be bought
from a public authority yet. A standard that asks another question belongs in a
policy file, not in a third built-in policy.

### Stop trusting an algorithm

A policy can also make the answers stricter. If an algorithm turns out to be weak, name it in your
policy file, and it
[stops counting](POLICIES.md#stop-trusting-an-algorithm) at once. Every report
made with such a policy says so near its top, so nobody mistakes its answers for
Clavesight's own.

### In the code

One type decides which algorithms count as post-quantum: `Trust`, in
the `internal/data/report/judgement` package. Every answer asks it, and a test
fails if a new one does not.

### Where each layer appears

| Output | Facts | Policy classifications | Readiness answers |
|---|---|---|---|
| Text, Markdown and HTML reports | yes | yes | yes |
| JSON report | yes | yes, in the `judged` block, with the policy used and what it does not trust | yes, in the `judged` block |
| Results file | yes | no | no |
| CBOM | yes | no | no |

The CBOM holds facts only. It is meant to be passed to other systems, which
apply their own policy, and a CBOM made from many machines' results would
otherwise mix the verdicts of whatever policies those scans used. The one
kind of rating it keeps is each algorithm's strength from published tables:
`classicalSecurityLevel` (NIST SP 800-57) and `nistQuantumSecurityLevel`
(FIPS 203 and 204), which are standard CycloneDX fields. Reports made later
from a results file work the readiness answers out again from the facts.

In the code, every command works in the same three steps, kept apart:

| Step | Package | What it does |
|---|---|---|
| Scan | `internal/scan` | gathers facts. It is not given a policy, and a test stops it from importing any judging code |
| Judge | `internal/judge` | works out the verdicts and the readiness, for a report just made or one read from a results file |
| Draw | `internal/render` | writes the text, Markdown, web page, JSON or CBOM |

A verdict names what it judges by a *part* and an *item* (the
`internal/data/report/judgement` package) and is kept beside the facts, never
written into them. What Clavesight knows about products, such as which version
of each library first had ML-KEM, is in one package,
`internal/data/catalogue`. A correction there reaches every saved result the
next time a report is made.

---

## Results, history and the CBOM

- **Results file:** every scan adds each report as one JSON line to
  `clavesight.jsonl` (or the file `--save` names), and prints only a summary
  unless `--full` or `--format` asks for the full report. Network scans, client reports and host scans from many machines can
  share one file, so it becomes a history of the environment.
- **Machines and sites:** reports are told apart by machine and by
  `--site`, so private addresses reused in different networks do not get
  mixed up.
- **Readiness report:** `clavesight report results.jsonl` takes the newest result for
  each server, client and machine, and lists what most needs changing first.
- **CBOM:** a CycloneDX Cryptography Bill of Materials, for one report or
  (from `clavesight report`) for the whole environment. It lists all the cryptography
  found, not only what matters for post-quantum, and links server
  certificate chains to the roots that machines trust. It holds facts
  only, with no policy classifications or readiness answers (see
  [Facts, policy and readiness](#facts-policy-and-readiness)). In an
  environment CBOM, anything found on several machines (an algorithm, a
  root certificate) is listed once and linked to each of them.

---

## What Clavesight does not do

- It does not look for known vulnerabilities (CVEs). Tools such as Syft,
  Trivy and Grype do that; packages are recorded with package URLs (purls)
  so those tools can use them.
- It does not log in, guess passwords, or read private keys.
- It does not run the programs it finds, or start or stop services.
- It does not read users' own SSH settings, users' certificate stores on
  Windows, or browsers' own certificate databases.
- It does not log in to other machines to scan them: run it on each one.

---

## How Clavesight is tested

- **Tests:** `go test ./...` runs every test. The network tests start
  their own small servers and clients on the computer's own loopback
  address, and the host-scan tests build sample machines in temporary
  folders, so no network, test machine or other outside service is
  needed. Real products are tried by hand; the results are in
  [TESTED.md](TESTED.md).
- **The JSON schema** is made from the program's own types, and a test fails
  if the two differ.
- **The pages in `docs/`** are tested too: each needs its title, introduction,
  contents list and "Next", stays within a length limit, and has no broken
  links (`internal/doccheck`).
- **Fuzz tests:** everything Clavesight reads comes from somewhere it does
  not control: a server's or a client's messages, files on a scanned
  machine (where any user may have written them), and results files that
  people keep and edit. Each reader has a fuzz test (the `Fuzz...`
  functions in the `fuzz_test.go` files), which feeds it random changes of
  real messages or files, to find input that makes it crash, hang or use
  too much memory. `go test ./...` runs each one only on its starting
  inputs, which takes milliseconds. To search for new problems, run one
  at a time for as long as you like, for example:

  ```sh
  go test ./internal/scan/protocols/tlsscan -run '^$' -fuzz '^FuzzServerReply$' -fuzztime 10m
  ```

  An input that causes a problem is saved in the package's
  `testdata/fuzz` folder. Keep it there once the problem is fixed: from
  then on `go test ./...` tries it every time.

---

## Next

- [How a network scan works](INTERNALS-NETWORK.md): servers and clients.
- [How a host scan works](INTERNALS-HOST.md): what is read on a machine.
- [The results file and the JSON report](SCHEMA.md): what a record holds.
