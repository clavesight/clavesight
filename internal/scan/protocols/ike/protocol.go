package ike

// This file is what the rest of the scan uses this package by (see package protocol).

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocol"
)

// Scanning scans a server for the subject of the same name (package subject/ike), which
// judges and draws what is found. It holds nothing.
type Scanning struct{}

var _ protocol.Scanning = Scanning{}

// Scan fills in the report's IKE part.
func (Scanning) Scan(report *netreport.Server, target protocol.Target) {
	s := &Scanner{Address: target.Address, Via: target.Via, Timeout: target.Timeout, NATTraversal: strings.HasSuffix(target.Address, ":4500")}
	report.IKE = s.Scan()
}

// Listening reads the IKE clients that connect in listening mode. It holds nothing.
type Listening struct{}

var _ protocol.DatagramListener = Listening{}

func (Listening) Name() string { return netreport.ProtocolIKE }

// ClientsName, UDPPorts and PortReason say when listening mode expects IKE
// clients (protocol.DatagramListener): it uses UDP, on ports 500 and 4500.
func (Listening) ClientsName() string { return "IKE (VPN)" }
func (Listening) UDPPorts() []string  { return []string{"500", "4500"} }
func (Listening) PortReason() string {
	return "guessed from the port number (IKE uses UDP); use `--protocol NAME` to override"
}

// Conversation is the number the client chose for the attempt, which it
// repeats when it sends its message again.
func (Listening) Conversation(datagram []byte) string { return InitiatorSPI(datagram) }

// ReadDatagram reads the client's first message (client.go).
func (Listening) ReadDatagram(report *netreport.Client, datagram []byte) (reply []byte) {
	report.IKE, reply = ScanClient(datagram)
	return reply
}
