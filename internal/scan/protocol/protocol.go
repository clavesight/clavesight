// Package protocol is what the scan asks of each protocol: how to scan a server
// (Scanning, or Carrier for one that carries TLS inside it) and how to read a client in
// listening mode (StreamListener and DatagramListener).
//
// Each protocol is a package under scan/protocols. Package scanner has the table of what
// scans servers (scans.go), and package listener that of what reads clients. Judging and
// drawing what was found is the business of the subjects (package subject), which know
// nothing of this: a program that only judges saved results needs no scanner.
package protocol

import (
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/util/connect"
)

// Scanning scans a server and fills in the part of the report that a network subject
// judges and draws.
type Scanning interface {
	// Scan scans the server and puts the result in its part of the report.
	Scan(report *netreport.Server, target Target)
}

// Target says what a protocol is to scan: where the server is, and the names the user
// gave for it.
type Target struct {
	// Address is the "ip:port" to send to, and Port the port alone.
	Address string
	Port    string
	// Host is the host name or IP address the user asked for, and
	// ServerName the name to send in the handshake (empty to let the
	// scanner choose).
	Host       string
	ServerName string
	// Timeout is how long to wait for each step.
	Timeout time.Duration
	// Via is how the connections are to be opened (package connect): nil
	// for the ordinary way, from this machine's own network.
	Via connect.Way
	// Chosen is true when the user named the protocol (--protocol), false
	// when it was tried because of the port number.
	Chosen bool
	// Key is a secret the user gave for this protocol, whose type only
	// the carrier knows (OpenVPN's shared key); nil if none.
	Key any
}
