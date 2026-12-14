package openvpn

// Fuzz tests: they feed the OpenVPN control channel with random changes of
// a realistic server's packets, to find input that makes the code crash
// (a "panic"), hang or use too much memory. A server can send anything at
// all.
//
// "go test" runs the fuzz test only on its starting packets (and on any
// input saved in testdata/fuzz after an earlier find). To search for new
// problems, run:
//
//	go test ./protocols/openvpn -run '^$' -fuzz '^FuzzServerPackets$' -fuzztime 5m

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// FuzzServerPackets checks the opening exchange and the reading of the TLS
// bytes the server sends, over TCP, where each packet has a 2-byte length in
// front.
func FuzzServerPackets(f *testing.F) {
	server := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	// The server's opening packet, then TLS bytes in two packets that
	// arrive in the wrong order, each acknowledging ours.
	stream := framed(packet{opcode: opHardResetServer, session: server, acks: []uint32{0}, id: 0})
	stream = append(stream, framed(packet{opcode: opControl, session: server, id: 2, payload: []byte("world")})...)
	stream = append(stream, framed(packet{opcode: opControl, session: server, acks: []uint32{1}, id: 1, payload: []byte("hello ")})...)
	f.Add(stream)

	f.Fuzz(func(t *testing.T, stream []byte) {
		conn, err := Connect(&replayConn{reply: bytes.NewReader(stream)}, true, time.Second, nil)
		if err != nil {
			return
		}
		into := make([]byte, 100)
		for {
			if _, err := conn.Read(into); err != nil {
				return
			}
		}
	})
}

// framed is a packet as sent over TCP: its length, then the packet.
func framed(p packet) []byte {
	data := p.bytes()
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
}

// replayConn is a connection whose other end sends the given bytes and then
// hangs up. What is written to it is thrown away.
type replayConn struct {
	net.Conn // left empty: only the methods below are used
	reply    *bytes.Reader
}

func (c *replayConn) Read(into []byte) (int, error)    { return c.reply.Read(into) }
func (c *replayConn) Write(data []byte) (int, error)   { return len(data), nil }
func (c *replayConn) SetDeadline(time.Time) error      { return nil }
func (c *replayConn) SetReadDeadline(time.Time) error  { return nil }
func (c *replayConn) SetWriteDeadline(time.Time) error { return nil }
