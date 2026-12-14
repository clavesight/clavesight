// Package hostscan scans the machine clavesight runs on ("clavesight
// host"): which cryptographic libraries and runtimes are installed, which
// versions, and how the system is set up to use them. It is the
// counterpart of the scanner package, which looks at servers from the
// network.
//
// It reports:
//
//   - the machine: name, operating system, addresses, administrator rights;
//   - the cryptographic libraries in the folders the system loads
//     libraries from (Linux, FreeBSD and Windows), with their versions
//     read from the files, and OpenSSL 3's provider modules;
//   - for each, the package it came from, and other cryptography packages
//     installed (rpm, dpkg, apk or FreeBSD pkg; on Windows the installed
//     programs);
//   - FIPS mode, Red Hat's system-wide crypto policy (with every algorithm
//     it allows, classified like the network scan's), and openssl.cnf;
//   - the trust stores (Linux, FreeBSD, Windows and each Java) and the
//     root CAs in them;
//   - Java installations and their security settings;
//   - on Windows, what SChannel (Windows' TLS) allows, Windows'
//     cryptography files and the algorithms CNG offers;
//   - with the disk search, bundled libraries and Java, libraries inside
//     Java archives, and Go programs.
//
// As with the network scans, the scanner records facts, and the security
// policy (package policy) judges them.
package hostscan
