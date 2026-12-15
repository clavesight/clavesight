// Package sshscan finds out what an SSH server or client supports, from the
// messages it sends at the start of a connection.
//
// For a server (Scanner.Scan) it reads the list of algorithms the server
// sends, then fetches each kind of host key it has. For a client that
// connects to clavesight's listening mode (ScanClient) it reads the list the
// client sends. registry.go names every algorithm, with the building blocks
// ("primitives") a security policy classifies. Start reading at scan.go.
package sshscan
