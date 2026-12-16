# Results files from each release

One small results file from each release of clavesight, read by the tests
in `cmd/clavesight/oldresults_test.go` to make sure that today's version
still reads them correctly, in every format `-from` offers.

Each was made with the release built from its tag, on the AlmaLinux test
machine, with the same scans (spelt as those releases took them: from
v0.5.0, `-output` is `-save`):

```sh
clavesight -output vX.Y.Z.jsonl 172.28.135.80 22          # its own SSH server
clavesight -output vX.Y.Z.jsonl 172.28.135.60 443         # the Windows test machine's HTTPS server
clavesight -output vX.Y.Z.jsonl -timeout 3s 127.0.0.1 9   # nothing listening: a failed target
clavesight -listen 127.0.0.1:8443 -count 1 -output vX.Y.Z.jsonl &
curl -sk https://127.0.0.1:8443/                          # a TLS client
sudo clavesight host -search-path /etc -output vX.Y.Z.jsonl
```

v0.5.0 also scanned the Windows server's HTTP/3, so its file has a second
answer for that server.

These files are never edited: they are what each release wrote. When a
release is made, add its file the same way, and its expected answers to
`expectedByRelease` in the test.
