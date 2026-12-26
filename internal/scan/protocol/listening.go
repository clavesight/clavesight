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
	// Name is the name of the client subject that judges what is read (VNC's report is a
	// TLS one, which the TLS subject judges).
	Name() string

	// StartedBy says whether the client's first bytes, eight at most, are this protocol's,
	// and gives the sentence that the report then gives.
	StartedBy(first []byte) (detected string, yes bool)

	// SilentReason is the sentence the report gives when a client that
	// sends nothing is taken to speak this protocol; "" if it never is.
	// Only one protocol may give one.
	SilentReason() string

	// SilentPorts are the ports on which a client that sends nothing is taken to speak
	// this protocol, as it waits for the server's greeting; none for most.
	SilentPorts() []string

	// ReadClient reads what the client offers from in, answering on out if
	// the protocol needs that, and puts it in its part of the report.
	ReadClient(report *netreport.Client, in *bufio.Reader, out io.Writer)
}

// DatagramListener reads the clients of a protocol over UDP in listening mode.
// Its Name is what --protocol takes and the report's Protocol says.
type DatagramListener interface {
	// Name is the name of the client subject that judges what is read (DTLS's report is a
	// TLS one, which the TLS subject judges).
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

// DatagramGatherer is a DatagramListener whose clients' first message can take several
// datagrams. The listener keeps those from one address, and gives all of them to Gather each
// time one comes.
type DatagramGatherer interface {
	DatagramListener

	// Gather puts the message together, for Conversation and ReadDatagram, and says what the
	// datagrams so far amount to. If the message is not whole when the time is up, it is read
	// as it is. reply answers the last datagram, where the protocol needs that (or nil).
	Gather(datagrams [][]byte) (message []byte, state Gathered, reply []byte)
}

// Keyed is a protocol that clients speak over UDP and over TCP, and which can need a key to
// be read.
type Keyed interface {
	DatagramGatherer
	StreamListener

	// WithKey gives a reader that uses the key, of the protocol's own type.
	WithKey(key any) Keyed
}

// Gathered is what a client's datagrams so far amount to.
type Gathered int

const (
	GatheredWhole   Gathered = iota // all there is to read, or nothing that can be read
	GatheredPart                    // more must come
	GatheredNothing                 // nothing to report: forget them
)
