// Package tlsscan finds out what a TLS server or client supports, by
// talking TLS to it.
//
// For a server (Scanner.Scan) it connects many times, offering a narrow
// choice each time, to list the versions, cipher suites, key exchange
// groups and signature schemes it accepts, and its certificates. For a
// client that connects to clavesight's listening mode (ScanClient) it reads
// the client's first message, which lists everything the client offers.
// registry.go names every algorithm, with the building blocks ("primitives")
// a security policy classifies. Start reading at scan.go.
package tlsscan
