// Package certinfo describes certificates and public keys: the kind and size
// of a key, what a certificate was signed with, its extensions and its
// names.
//
// It holds facts only, and knows nothing about how a certificate was come
// by: the TLS scanner, the host scan and the reports all use it. Building and
// checking a chain during a TLS scan stays in protocols/tlsscan.
package certinfo
