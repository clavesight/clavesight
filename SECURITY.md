# Security policy

## Reporting a problem

Please report a security problem in clavesight privately, not in a public
issue. Open the
[security advisory form](https://github.com/clavesight/clavesight/security/advisories/new)
("Report a vulnerability" on the repository's Security tab). Only the
maintainer can read it.

Say which release you used (`clavesight -version`), what happens, and how to
make it happen. Reports often hold details of real servers and machines:
leave out names, addresses and keys that the problem does not need.

## What counts

- A server, file or results file that makes clavesight crash, hang, use
  unreasonable memory, or run something.
- clavesight revealing what it should not, such as a private key or a
  password, in a report or on the network.
- An answer that says something is ready for post-quantum cryptography when
  it is not. This is as serious as the others: people act on it.

## Fixes

Fixes go into the latest release. Earlier releases are not patched.
