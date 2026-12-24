package protocol

// This file is for listening mode, where clients connect to clavesight.

import (
	"bufio"
	"io"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

// StreamListener reads the clients of a protocol over TCP in listening mode
// (TLS is read by the listener, which also handles STARTTLS). Its Name is
// what --protocol takes and the report's Protocol says.
type StreamListener interface {
	// Name is the name of the client subject that judges what is read.
	Name() string

	// ClientStart is how the client's first message starts ("SSH-"), at
	// most 8 bytes, and the sentence the report gives when a client was
	// recognised by it.
	ClientStart() (start, detected string)

	// SilentReason is the sentence the report gives when a client that
	// sends nothing is taken to speak this protocol; "" if it never is.
	// Only one protocol may give one.
	SilentReason() string

	// ReadClient reads what the client offers from in, answering on out if
	// the protocol needs that, and puts it in its part of the report.
	ReadClient(report *netreport.Client, in *bufio.Reader, out io.Writer)
}

// DatagramListener reads the clients of a protocol over UDP in listening mode.
// Its Name is what --protocol takes and the report's Protocol says.
type DatagramListener interface {
	// Name is the name of the client subject that judges what is read.
	Name() string

	// ClientsName is what the program calls the clients it waits for
	// ("IKE (VPN)").
	ClientsName() string

	// UDPPorts are the ports on which this protocol is assumed when none is
	// given, and PortReason the sentence the report then gives.
	UDPPorts() []string
	PortReason() string

	// Conversation says which attempt a datagram belongs to, so that a
	// message sent again is answered again but reported once; "" if it
	// cannot tell.
	Conversation(datagram []byte) string

	// ReadDatagram reads a client's first message into its part of the
	// report, and gives the reply to send (nil for none).
	ReadDatagram(report *netreport.Client, datagram []byte) (reply []byte)
}
