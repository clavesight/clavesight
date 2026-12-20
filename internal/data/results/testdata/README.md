# Results files from each release

One small results file from each release of clavesight, read by the tests
in `cmd/clavesight/oldresults_test.go` to make sure that today's version
still reads them correctly, in every format `clavesight report` offers.

Each was made with the release built from its tag, on the AlmaLinux test
machine, with the same scans. The commands below are those of v0.8.0: earlier
releases wrote options with one dash, and up to v0.4.0 called `--save` `-output`:

```sh
clavesight 172.28.135.80 22 --save vX.Y.Z.jsonl           # its own SSH server
clavesight 172.28.135.60 443 --save vX.Y.Z.jsonl          # the Windows test machine's HTTPS server
clavesight 127.0.0.1 9 --save vX.Y.Z.jsonl --timeout 3s   # nothing listening: a failed target
clavesight listen 127.0.0.1:8443 --count 1 --save vX.Y.Z.jsonl &
curl -sk https://127.0.0.1:8443/                          # a TLS client
sudo clavesight host --search-path /etc --save vX.Y.Z.jsonl
```

Any free port will do for listening: v0.7.0 and v0.7.1 used 18443, as nginx on
the test machine by then held 8443.

v0.5.0 also scanned the Windows server's HTTP/3, so its file has a second
answer for that server.

These files are never edited: they are what each release wrote. When a
release is made, add its file the same way, and its expected answers to
`expectedByRelease` in the test.
