// Package connect is how a scan opens its network connections.
//
// Every scanner opens its connections through a Way, not through package
// net itself, so that the caller decides where they are made from:
//
//   - Direct, the ordinary way: from this machine's own network.
//   - A Namespace (Linux): from inside the network of a running container.
//
// The second is what the host scan uses for a service in a container. A
// container has a network of its own and chooses its addresses there. Were
// its services connected to from this machine, at the address the container
// shows, a container could show any address it liked and have the scan, with
// this machine's reach, connect to another machine. Made from inside the
// container's network, a connection can go only where the container's own
// can.
//
// A Way that is nil means Direct, so a scanner made without one works as
// before.
package connect

import (
	"crypto/tls"
	"net"
	"time"
)

// Way opens connections and UDP sockets. Its methods may be called from
// several goroutines at once.
type Way interface {
	// Dial connects to address ("ip:port") over network ("tcp" or "udp"),
	// waiting no longer than timeout, as net.DialTimeout does.
	Dial(network, address string, timeout time.Duration) (net.Conn, error)

	// ListenPacket opens a UDP socket on a free port of every address, to
	// send from and receive at (QUIC needs one of its own).
	ListenPacket() (net.PacketConn, error)
}

// Direct connects from this machine's own network, as package net does.
var Direct Way = direct{}

type direct struct{}

func (direct) Dial(network, address string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout(network, address, timeout)
}

func (direct) ListenPacket() (net.PacketConn, error) {
	return net.ListenPacket("udp", ":0")
}

// orDirect gives the way to use: Direct if none was chosen.
func orDirect(way Way) Way {
	if way == nil {
		return Direct
	}
	return way
}

// Dial connects by the given way (Direct if nil). See Way.Dial.
func Dial(way Way, network, address string, timeout time.Duration) (net.Conn, error) {
	return orDirect(way).Dial(network, address, timeout)
}

// ListenPacket opens a UDP socket by the given way (Direct if nil). See
// Way.ListenPacket.
func ListenPacket(way Way) (net.PacketConn, error) {
	return orDirect(way).ListenPacket()
}

// DialTLS connects over TCP by the given way and completes a TLS handshake
// with config. timeout covers both together, as it does in
// tls.DialWithDialer. The connection is returned with no deadline set.
func DialTLS(way Way, address string, timeout time.Duration, config *tls.Config) (*tls.Conn, error) {
	deadline := time.Now().Add(timeout)
	plain, err := Dial(way, "tcp", address, timeout)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(plain, config)
	err = conn.SetDeadline(deadline)
	if err == nil {
		err = conn.Handshake()
	}
	if err == nil {
		err = conn.SetDeadline(time.Time{})
	}
	if err != nil {
		plain.Close()
		return nil, err
	}
	return conn, nil
}
