// Package connecttest has a made-up way to connect (see package connect), for
// tests of what a scanner does when a connection goes wrong at a chosen
// place. No network is used, so it always goes wrong in the same way.
package connecttest

import (
	"bytes"
	"errors"
	"io"
	"net"
	"time"
)

// The reasons a made-up connection fails.
var (
	ErrDial  = errors.New("made up: cannot connect")
	ErrWrite = errors.New("made up: cannot send")
)

// Server is a way to connect to a made-up server. Set the fields before use;
// it is for one goroutine at a time.
type Server struct {
	// Says is what the server sends on each connection, in order, before it
	// hangs up. The last is repeated, and with none nothing can connect.
	Says []string

	// Writes is how many times the scanner may write on each connection
	// before that fails; 0 is no limit, and a negative number none at all.
	Writes int

	// Conns are the connections made, and Timeouts what was asked for each.
	Conns    []*Conn
	Timeouts []time.Duration
}

// Dial makes the next connection.
func (s *Server) Dial(_, _ string, timeout time.Duration) (net.Conn, error) {
	s.Timeouts = append(s.Timeouts, timeout)
	if len(s.Says) == 0 {
		return nil, ErrDial
	}
	says := s.Says[min(len(s.Conns), len(s.Says)-1)]
	conn := &Conn{reply: bytes.NewReader([]byte(says)), writes: s.Writes}
	s.Conns = append(s.Conns, conn)
	return conn, nil
}

// ListenPacket is not made up: nothing has needed it.
func (s *Server) ListenPacket() (net.PacketConn, error) { return nil, ErrDial }

// Conn is one made-up connection.
type Conn struct {
	net.Conn // left empty: only the methods below work

	Sent     bytes.Buffer // what the scanner wrote
	Closed   bool
	Deadline time.Time // as last set

	reply  *bytes.Reader
	writes int
	wrote  int
}

func (c *Conn) Read(into []byte) (int, error) {
	if c.Closed {
		return 0, net.ErrClosed
	}
	return c.reply.Read(into)
}

func (c *Conn) Write(data []byte) (int, error) {
	if c.Closed {
		return 0, net.ErrClosed
	}
	if c.writes < 0 || c.writes > 0 && c.wrote == c.writes {
		return 0, ErrWrite
	}
	c.wrote++
	return c.Sent.Write(data)
}

func (c *Conn) Close() error                       { c.Closed = true; return nil }
func (c *Conn) SetDeadline(t time.Time) error      { c.Deadline = t; return nil }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }
func (c *Conn) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1} }
func (c *Conn) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 2} }

var _ io.ReadWriteCloser = (*Conn)(nil)
