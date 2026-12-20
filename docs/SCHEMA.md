# The results file: what a record holds

This page is for anyone who wants to build something around Clavesight: a
collector that gathers results from many machines, a database that keeps
them, or a web page that shows them. It says what is in a record, what
Clavesight promises about it, and what a program reading the file can rely on.

If you only want to read a report, the [user guide](README.md) and
[REPORTS.md](REPORTS.md) are the places to start. How the results file is
used day to day is in [REPORTS.md](REPORTS.md#the-results-file).

> **Draft.** This page describes format 3, which Clavesight writes from
> v0.7.0. The principles below are settled, and every field is listed in the
> [formal schema](#the-formal-schema). Fields may still change until the
> schema is called stable.

---

## Contents

1. [The shape of the file](#the-shape-of-the-file)
2. [The four kinds of record](#the-four-kinds-of-record)
3. [How values are written](#how-values-are-written)
4. [How much a scan covered](#how-much-a-scan-covered)
5. [The formal schema](#the-formal-schema)
6. [The principles](#the-principles)
7. [Changes over time](#changes-over-time)
8. [If you are building a collector or a database](#if-you-are-building-a-collector-or-a-database)
9. [Open points](#open-points)
10. [Next](#next)

---

## The shape of the file

The results file is JSON Lines: one complete JSON record on each line, added to
the end of the file after every scan. Nothing already in the file is ever
changed. Any tool that reads JSON can read it, with or without Clavesight.

Every record starts with the same few fields, followed by the report itself:

```json
{"record":"server","format":3,"clavesight_version":"v0.7.0",
 "saved_at":"2026-12-17T10:02:41Z","scanned_from":"scan-box",
 "machine_id":"5bba1bd9dde58877","machine_id_source":"system",
 "site":"london",
 "record_id":"019a2f6e-8c1d-7b42-9a3e-5d0c2f7b1e64",
 "run_id":"019a2f6e-8a90-7c15-b7d2-4e91a6c03f28",
 "run_targets":1,"server_report":{ ... }}
```

(Shown on several lines to be readable; in the file it is one line.)

| Field | Meaning |
| --- | --- |
| `record` | the kind of record: `server`, `client`, `host` or `error` |
| `format` | the version of the record's layout (see [Changes over time](#changes-over-time)); a record with none is format 1 |
| `clavesight_version` | the version of Clavesight that wrote it |
| `record_id` | a UUID that tells this record from every other |
| `run_id` | a UUID shared by the records of one run of clavesight: a list of targets, one host scan or one listening session |
| `run_targets` | how many targets the run had, each making one record; `null` for a listening session, which has no number known in advance |
| `saved_at` | when it was written, in UTC (this is the clock of the machine that scanned) |
| `scanned_from`, `machine_id`, `machine_id_source` | the machine Clavesight ran on, and where its identifier came from (`system`, `mac`, `hostname` or `option`; the first is the most dependable) |
| `site` | the network the scan was made in, if the person scanning said (`--site`) |

The report is in a field named for the kind: `server_report`, `client_report`
or `host_report`.

---

## The four kinds of record

| Kind | What it is | Holds |
| --- | --- | --- |
| `server` | a scan of one server over the network | `server_report`: the same facts as `--format json` for a server, without its `verdicts` |
| `client` | a client seen in listening mode | `client_report` |
| `host` | a scan of the machine Clavesight ran on (`clavesight host`) | `host_report` |
| `error` | a target that could not be scanned | `target` (its `host`, and its `port` as a number) and `error` |

A failed scan is kept as a record of its own, so that a missing server shows up
as missing instead of simply not being there.

### What identifies a thing

Several records can describe the same thing at different times. Clavesight
treats these as the same thing, and keeps the newest as the current state
(the older ones stay in the file as history):

- **A server:** its host name or address, its port and the TLS server name
  asked for, with the site if there was one. The machine that scanned is part
  of the identity too for `localhost`, and, when there is no site, for a name
  or address that means something only on its own network: a name with no dot
  (`web01`), a `.local` name, or a private, link-local or shared
  (100.64.0.0/10) address. Two networks can each have their own. TCP and UDP
  on one port are two servers: a server report's `target.transport` says which
  it was.
- **A client:** its address, the port it connected to, the protocol (and for
  SSH, the client's banner), the machine it connected to, and the site.
- **A machine:** its machine identifier and the site.

### Who says what

Clavesight makes `record_id` and `run_id` itself, when it writes the record,
so it needs no server to ask. They are never renumbered. They tell records
apart but prove nothing, as anyone who can write a record can choose them.

`saved_at` is the scanning machine's claim about the time, and that machine's
clock may be wrong. A central store should record for itself when a record
arrived and who sent it.

---

## How values are written

These hold everywhere in a record of format 3.

| Kind of value | How it is written | When it is not known |
| --- | --- | --- |
| Yes or no | `true` or `false` | `null`, which also means "does not apply" |
| Port | a number: `443` | `null` |
| Key size in bits | a number: `3072` | `null` (also for a thing with no key size) |
| Count | a number | always written |
| List | `[...]` | an empty list is `[]`, never `null` |
| A part of a report, such as `tpm` or `ssh` | an object | `null` when there is none |
| Text | a string | usually left out when empty |
| Time | RFC 3339, in UTC | |
| Duration | a number of seconds, in a field ending `_seconds` | |

The difference between `false` and `null` matters. `"fips_mode":false` says
that the scan looked and FIPS mode is off; `"fips_mode":null` says that it
could not tell. A program should not treat the two alike.

Every field name is lower case with underscores.

---

## How much a scan covered

An empty list can mean that a scan found nothing, or that it never looked. To
tell the two apart, each server, client and host report has a `coverage`
object:

| Field | What it holds |
| --- | --- |
| `complete` | `true` if nothing stopped the scan from checking what it set out to check |
| `incomplete` | why not, in fixed words such as `"no answer"`, `"blocked"` or `"not administrator"` |
| `not_looked_at` | parts left out, such as `"service_check"` when you did not use `--probe-services` (not for clients) |
| `options` | the options that change what a scan looks at, such as the timeout |

The report's `problems` and `notes` still explain, in sentences, what
happened. A `complete` scan can have problems of its own to report.

A few things to keep in mind:

- **A host scan run without administrator (root) rights is never complete.**
- **`complete` is about this scan's own checks.** Some things are never
  checked, such as SSL 2.0 and SSL 3.0.
- **A redirect or QUIC scan** inside a server report has its own `coverage`.
- **An `error` record** has none: the scan did not happen.
- **Records from older releases** have `"coverage": null`, or no such field.

---

## The formal schema

[schema/record.schema.json](schema/record.schema.json) describes one line of a
format 3 results file as a [JSON Schema](https://json-schema.org/) (draft
2020-12). It lists every field, its type, what it holds, and which fields are
always there. Most JSON Schema libraries can check a record against it, or generate types
from it.

A few things to know when using it:

- **Check one line at a time,** not the whole file, and only lines whose
  `format` is 3.
- **It allows fields it does not list,** because a later Clavesight may add
  some. Do not tighten it to reject them.
- **Fixed words are listed under `examples`.** Where a text field holds one of
  a set of words, such as `"listening"`, `"running"` or `"not seen"`, the list
  is every word this version of Clavesight writes. It is not an `enum`, because
  a later version may add a word, and such a record should not be rejected.
  An empty string can also appear, meaning not set or not known.
- **Text without a list is for people to read,** or comes from the thing
  scanned, such as a name or a version. Do not rely on its wording.
- **It does not cover `--format json`,** which is a report with its `verdicts`,
  not a record.

The schema is made from the program's own types. Clavesight's tests fail if
the two differ, if a field has no description, or if a record does not match.

---

## The principles

These are the rules that decide what may be in a record. They are meant to
stay fixed, because everything that reads the file depends on them.

### 1. A record holds facts, and only facts

A record says what the scan saw: "this server accepts the X25519MLKEM768
group", "this file is OpenSSL 3.5.9 and the package manager says it belongs to
`openssl-libs`". It never says what that means. It holds no verdict from a
policy, no name of the policy, and no readiness answer ("ready", "partly",
"not ready").

This is on purpose. Results come from many machines, scanned at different
times by different versions of Clavesight. If each record carried its own
judgement, the judgements would disagree, and an improved rule could not be
applied to an old scan. Kept as facts, a record can be judged again whenever
the policy or the rules improve, with no new scan. Clavesight itself does this
every time it reads a results file (`clavesight report`).

### 2. What can be worked out is not saved

If a value follows from other facts in the record, it is not stored beside
them; it is worked out when the record is read. A certificate's key algorithm
and signature are facts. Whether that certificate is "ready for post-quantum
cryptography" is a conclusion drawn from them, so it is not in the record.

A fact that only the scanned machine could supply is recorded as that fact.
For example, which programs have a given library file open is recorded as
`readiness_facts`, because it cannot be found out later from anywhere else.

### 3. What the scan saw is kept as it was written

Some things cannot be recreated after the event: a banner a server sent, the
reason a file could not be read ("permission denied"), a note the scanner made
about an unusual answer, the comment on an SSH key. These are observations, and
they are kept in plain English, exactly as the scan wrote them. Where a scan
says something in a sentence, the sentence is the record.

Two things follow for a program that reads them:

- A sentence is for people to read. Do not match on its wording or count its
  words: Clavesight may improve how it phrases a message in a later version.
- Anything a program needs to match or count is in a field of its own, as a
  number, a true or false, or a short fixed word, not inside a sentence.

### 4. A record stands on its own

Each line holds everything needed to understand that scan. It does not point at
another line, and it does not need the lines around it. A line can be moved,
copied, sent to a server or stored on its own.

### 5. Records are never edited

A record is written once. A correction is a new scan, which becomes the newest
record for that thing. History is kept, and can be read.

---

## Changes over time

A file written by one version of Clavesight must be readable by all the later
ones.

The other way round holds only within a format. An older Clavesight can read
newer records of a format it knows, but it cannot be relied on to read a later
format. In particular, **v0.6.1 and earlier cannot read format 3**: they skip
each such record with a warning that it "is not complete JSON", although
nothing is wrong with the file. Upgrade the machine that reads the results
before, or along with, the machines that write them.

- **Fields are only added.** A field is not removed, renamed or given a new
  meaning in the same format. A reader ignores a field it does not know.
- **The format number goes up** only when an older reader would get a record
  wrong:

  | Format | Written by | What changed |
  | --- | --- | --- |
  | 1 | releases up to v0.4.0 | the first layout, which also kept the policy's verdicts among the facts |
  | 2 | v0.5.0 to v0.6.1 | facts only |
  | 3 | v0.7.0 onwards | ports and sizes are numbers, yes and no are `true` and `false`, and what is not known is `null` |

- **Clavesight reads every earlier format.** The older spellings, such as a
  port written as text or `"yes"` for `true`, are read as they always were.
  Records already in a file are not rewritten, so one file can hold several
  formats, and a program reading it should check `format` on each line.
- **Reading a field it does not know** gives a warning, once, and the rest of
  the record is read.
- **Every release is tested** against a results file written by each earlier
  release.

---

## If you are building a collector or a database

- **Keep the whole line as it arrived,** and take a few fields out for
  searching: `record`, `format`, `saved_at`, `machine_id`, `site`, and the
  name of the server or machine. A newer Clavesight adds fields; if you keep
  the line, you lose nothing when it does.
- **Recognise a record you already have** by its `record_id`. Keep the first
  copy, and report it if a later one differs. Records written before the IDs
  were added have none.
- **Look for missing records** by counting those with one `run_id` against
  their `run_targets`. Fewer means that some have not arrived, or that the run
  was stopped before it finished.
- **Do not reject a record because of a field you do not know.** Store it.
- **Judge on reading,** with the policy you want, as Clavesight does. The
  records hold no verdicts to copy.
- **Do not trust `saved_at` to be right.** It is the scanning machine's clock.
  Keep the time your own system received the record as well.
- **Expect large records.** A host record is commonly 40 to 350 kilobytes, much
  of it the machine's trusted root certificates and the services it checked.
  The text compresses well.
- **Treat the store as sensitive.** Records name servers and machines, their
  addresses, users, file paths and certificates, and what is weak about each.
  They never hold passwords or private keys, but an attacker would still find
  them useful. Clavesight keeps a new results file
  [private](REPORTS.md#the-results-file); a central
  store deserves the same care.

---

## Open points

Not yet decided:

- The judging code is inside the program. How a separate web page applies a
  policy to the records is to be decided.

---

## Next

- [Reports and results](REPORTS.md): use the results file day to day.
- [Internals](INTERNALS.md): how the facts in a record are found.
