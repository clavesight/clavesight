// Package sysconfig reads the machine's settings that decide which
// cryptography is used: FIPS mode, openssl.cnf, the OpenSSH server and
// client settings, and the Windows registry. It reads facts only; the
// subjects that use them judge them.
package sysconfig
