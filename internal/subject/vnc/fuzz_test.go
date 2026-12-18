package vnc

import (
	"bytes"
	"net"
	"testing"
)

// replayConn is a connection whose other end sends the given bytes and then
// hangs up, and takes whatever is written to it.
type replayConn struct {
	net.Conn // left empty: only Read and Write are used
	reply    *bytes.Reader
}

func (c *replayConn) Read(into []byte) (int, error)   { return c.reply.Read(into) }
func (c *replayConn) Write(from []byte) (int, error) { return len(from), nil }

// FuzzServerReply reads what a VNC server sends before any login.
func FuzzServerReply(f *testing.F) {
	f.Add([]byte("RFB 003.008\n\x02\x01\x13\x00\x02\x00\x02\x00\x00\x01\x02\x00\x00\x00\x02"))
	f.Add([]byte("RFB 003.003\n\x00\x00\x00\x00\x00\x00\x00\x07too bad"))
	f.Add([]byte("RFB 003.008\n\x00\xff\xff\xff\xff"))
	f.Fuzz(func(t *testing.T, answer []byte) {
		s := &Scanner{}
		conn := &replayConn{reply: bytes.NewReader(answer)}
		if _, _, err := s.open(conn); err != nil {
			return
		}
		rest := conn.reply
		if _, err := veNCryptSubtypes(conn); err != nil {
			_, _ = rest.Seek(0, 0)
		}
		_, _ = readAppleLength(conn)
		readReason(conn)
	})
}
