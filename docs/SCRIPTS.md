# Use the JSON reports in scripts

The text report is for reading. To search, count or check results from a script,
use JSON. This page gives ready-made commands for [jq](https://jqlang.org) and
for PowerShell, which needs nothing extra on Windows.

## Contents

- [Quick start](#quick-start)
- [Choose the JSON](#choose-the-json)
- [What is not ready](#what-is-not-ready)
- [What is in use on a machine](#what-is-in-use-on-a-machine)
- [Across every server you scanned](#across-every-server-you-scanned)
- [Limits](#limits)
- [Next](#next)

## Quick start

List each server, machine and client with its post-quantum answer, using the
newest result for each:

```sh
clavesight report results.jsonl --format json |
  jq -r '.readiness_report | .servers[], .machines[], .clients[]
    | [.answer, .name] | @tsv'
```

```text
no	192.0.2.10:8443 (intranet.example.com)
yes	192.0.2.10:443 (www.example.com)
```

## Choose the JSON

| You want | Get it with | What it is |
| --- | --- | --- |
| what is ready and what is not | `report results.jsonl --format json` | one document, newest results only |
| everything about one server | `example.com 443 --format json` | one document |
| everything about this machine | `host --format json` | one document |
| everything about everything | `report results.jsonl --full --format json` | one document on each line, the overview first |
| every scan you have made | the results file | one record on each line, facts only |

You can also get a server's or machine's document later, without scanning again:
add `--name NAME` to `report results.jsonl --format json`.

Each document has what the scan saw in `server_report`, `client_report` or
`host_report`, and what Clavesight made of it in `judged`. See
[the JSON report](REPORTS.md#the-json-report).

In PowerShell, read a report into a variable first. The first line makes sure
that names with accents arrive intact:

```powershell
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$document = .\clavesight.exe report results.jsonl --format json | Out-String | ConvertFrom-Json
$report = $document.readiness_report
$all = @($report.servers) + @($report.machines) + @($report.clients) + @($report.images)
```

Read the results file one line at a time:

```powershell
$records = Get-Content -Encoding UTF8 results.jsonl | ForEach-Object { ConvertFrom-Json $_ }
```

## What is not ready

These use the report from `report results.jsonl --format json`. Save it once if
you have several questions:

```sh
clavesight report results.jsonl --format json > ready.json
```

Its `readiness_report` holds four lists: `servers`, `machines`, `clients` and
`images` (container images). Each entry has a `name`, a `service` and these
answers:

| Field | Values |
| --- | --- |
| `summary.key_exchange.state` | for a server or client: `No PQ`, `Encryption optional`, `Classical preferred`, `PQ with fallback` or `PQ only`; for a machine or image: `No PQ`, `PQ in some software` or `PQ in all software`; for any: `Unknown` |
| `summary.certificate.state` | `PQ`, `PQ with fallback`, `PQ in some` (a machine), `Classical`, `Unknown`, `Not checked` or `None found`; empty if the protocol has neither certificate nor host key |
| `summary.pq_readiness.state` | `Key exchange not ready`, `Certificate not ready`, `Ready` or `Unknown` |
| `answer` | whether a post-quantum key exchange can be used: `yes`, `partly`, `no`, `unknown` or `none`. `reasons` says why |

A web server and the HTTP/3 service it advertised have an entry each. A
container image has `summary.key_exchange` and `answer` only. A machine's
`answers` has one entry for each topic: TLS, SSH, VPN and so on.

**Everything that is not fully ready:**

```sh
jq -r '.readiness_report | .servers[], .machines[], .clients[], .images[]
  | select(.answer == "no" or .answer == "partly")
  | [.answer, .name, .service] | @tsv' ready.json
```

```powershell
$all | Where-Object { $_.answer -in 'no', 'partly' } | Format-Table answer, name, service
```

**The reasons, one on each line:**

```sh
jq -r '.readiness_report | .servers[], .machines[], .clients[], .images[]
  | select(.answer != "yes")
  | .name as $name | .reasons[] | [$name, .] | @tsv' ready.json
```

```text
192.0.2.10:8443 (intranet.example.com)	TLS 1.3, but no ML-KEM group accepted
```

```powershell
$all | Where-Object { $_.answer -ne 'yes' } | ForEach-Object {
  $name = $_.name
  $_.reasons | ForEach-Object { "${name}: $_" }
}
```

**Fail a job if any server is not ready.** `clavesight` exits with `0` when the
scan ran, whatever it found, so test the answer yourself:

```sh
jq -e '[.readiness_report.servers[] | select(.answer == "no")] | length == 0' ready.json
```

```powershell
if (@($report.servers | Where-Object { $_.answer -eq 'no' }).Count -gt 0) { exit 1 }
```

A server that could not be scanned is in `not_scanned`, not in `servers`. Check
that list too, so a server that is down does not pass.

## What is in use on a machine

A machine's document lists its TLS, SSH and other software under
`judged.readiness.parts`. Each part says whether it can use post-quantum
cryptography (`post_quantum`) and, where known, which `programs` use it and the
`ports` they listen on. Its certificates are parts too, with an `answer_id` of
`Certificate`.

| `use` | Meaning |
| --- | --- |
| `listening` | a program using it is waiting for connections |
| `running` | a program using it is running |
| `linked` | an installed program is built to use it, but none was seen running |
| `not seen` | no user was found |
| `set to start`, `switched off` | an SSH server that was not running, and whether it starts by itself |
| missing | not known |

**Software that is not ready and in use now:**

```sh
clavesight host --probe-services --format json > machine.json
jq -r '.judged.readiness.parts[]
  | select(.answer_id != "Certificate" and .post_quantum == "no"
      and (.use == "listening" or .use == "running"))
  | [.what, (.programs | join(", ")), (.ports | join(", "))] | @tsv' machine.json
```

```text
service on port 3306 (mariadbd, mysqld)	mariadbd, mysqld	3306
service on port 8444 (nginx)	nginx	8444
```

```powershell
$machine = .\clavesight.exe host --probe-services --format json | Out-String | ConvertFrom-Json
$machine.judged.readiness.parts |
  Where-Object { $_.answer_id -ne 'Certificate' -and $_.post_quantum -eq 'no' -and
    $_.use -in 'listening', 'running' } |
  Format-Table what, programs, ports -Wrap
```

[`--probe-services`](HOST-SERVICES.md) connects to the services listening on the
machine, which puts each one in the list; leave it out to make no connections.
Run the scan with `sudo`, as root or as administrator to see more of what is in
use.

**The machine's certificates, soonest to expire first:**

```sh
jq -r '.host_report.certificates[]
  | [.not_after, .public_key.algorithm, .subject] | @tsv' machine.json | sort
```

```powershell
$machine.host_report.certificates | Sort-Object not_after |
  Format-Table not_after, @{ Name = 'key'; Expression = { $_.public_key.algorithm } }, subject
```

## Across every server you scanned

These read the results file itself. It keeps every scan, so a server you scanned
twice appears twice.

**Server certificates, soonest to expire first:**

```sh
jq -r 'select(.record == "server") | .server_report
  | "\(.target.host):\(.target.port)" as $server
  | .tls.certificates[0]? // empty
  | [.not_after, $server, .public_key.algorithm, .subject] | @tsv' results.jsonl | sort
```

```text
2027-01-29T08:36:58Z	192.0.2.10:8443	ECDSA	CN=intranet.example.com
2027-03-20T08:36:58Z	192.0.2.10:443	RSA	CN=www.example.com
```

```powershell
$records | Where-Object { $_.record -eq 'server' } | ForEach-Object {
  $server = $_.server_report
  $certificate = $server.tls.certificates | Select-Object -First 1
  if ($certificate) {
    [pscustomobject]@{
      Expires = $certificate.not_after
      Server  = "$($server.target.host):$($server.target.port)"
      Key     = $certificate.public_key.algorithm
      Subject = $certificate.subject
    }
  }
} | Sort-Object Expires
```

**The TLS 1.3 key exchange groups each server accepts:**

```sh
jq -r 'select(.record == "server") | .server_report
  | "\(.target.host):\(.target.port)" as $server
  | .tls.key_exchange.tls13_groups[]? | [$server, .name] | @tsv' results.jsonl
```

```powershell
$records | Where-Object { $_.record -eq 'server' } | ForEach-Object {
  $server = $_.server_report
  foreach ($group in $server.tls.key_exchange.tls13_groups) {
    "$($server.target.host):$($server.target.port)  $($group.name)"
  }
}
```

**What your policy refuses on one server.** The results file holds no verdicts,
so ask for the server's report:

```sh
clavesight report results.jsonl --name example.com:443 --format json |
  jq -r '.judged.verdicts.tls.non_compliant[]'
```

## Limits

| Limit | What to do |
| --- | --- |
| `reasons` and other sentences are written for people, and their wording changes | decide on `answer` and `post_quantum`, not on text |
| the [published layout](SCHEMA.md) is still a draft | check `format`, and run your script again after you upgrade |
| the results file's records hold no answers | use `clavesight report` for answers |
| several targets in one run print one document on each line | jq reads them; in PowerShell, convert each line, as for the results file |

These reports list your weak systems. Keep the files you save as safe as the
results file.

## Next

- [Reports and results](REPORTS.md): every format, and what "ready" means.
- [The results file and the JSON report](SCHEMA.md): each field, for programs
  that store results.
