// Package openvpn carries a TLS handshake inside OpenVPN's control channel,
// so the TLS scanner (tlsscan) can examine an OpenVPN server.
//
// OpenVPN's control channel is ordinary TLS, split into OpenVPN's own
// packets:
//
//	opcode/key (1) | our session ID (8) | count of acknowledgements (1) |
//	acknowledged packet IDs (4 each) | their session ID (8, if any) |
//	packet ID (4, not in a pure acknowledgement) | TLS bytes
//
// Over TCP each packet has a 2-byte length in front. Over UDP, OpenVPN
// itself resends lost packets and puts them back in order, so this does too.
//
// The client opens with a "hard reset" and the server answers with one.
// Servers set up with "tls-auth" or "tls-crypt" sign or encrypt these with a
// shared key and silently ignore everyone else, so they cannot be scanned
// (or told from a closed port) without that key (key.go).
//
// The server's certificate and TLS choices come before it asks for the
// client's certificate, so no login is needed.
package openvpn

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/clavesight/clavesight/internal/scan/protocols/udppace"
)

// The opcodes used (the top five bits of the first byte).
const (
	opControl         = 4
	opAck             = 5
	opHardResetClient = 7
	opHardResetServer = 8
)

const (
	maxPayload = 1000 // TLS bytes in one packet, well within any path
	// maxPayloadWithKey leaves room for a sealed key, usually of 300 bytes (cryptv2.go).
	maxPayloadWithKey = 600
)

// ErrNoReply means nothing answered the opening packet.
var ErrNoReply = errors.New("no OpenVPN reply: not an OpenVPN server, or one that needs a tls-auth, tls-crypt or tls-crypt-v2 key")

// packet is one control channel packet.
type packet struct {
	opcode  byte
	session [8]byte
	acks    []uint32
	remote  [8]byte // the other side's session ID, sent with acks
	id      uint32  // not for opAck
	payload []byte
}

func (p packet) bytes() []byte {
	var b bytes.Buffer
	b.WriteByte(p.opcode << 3)
	b.Write(p.session[:])
	b.WriteByte(byte(len(p.acks)))
	for _, ack := range p.acks {
		binary.Write(&b, binary.BigEndian, ack)
	}
	if len(p.acks) > 0 {
		b.Write(p.remote[:])
	}
	if p.opcode != opAck {
		binary.Write(&b, binary.BigEndian, p.id)
		b.Write(p.payload)
	}
	return b.Bytes()
}

func parse(data []byte) (packet, error) {
	var p packet
	short := errors.New("short OpenVPN packet")
	if len(data) < 10 {
		return p, short
	}
	p.opcode = data[0] >> 3
	copy(p.session[:], data[1:9])
	count := int(data[9])
	data = data[10:]
	if len(data) < 4*count {
		return p, short
	}
	for i := 0; i < count; i++ {
		p.acks = append(p.acks, binary.BigEndian.Uint32(data[4*i:]))
	}
	data = data[4*count:]
	if count > 0 {
		if len(data) < 8 {
			return p, short
		}
		copy(p.remote[:], data)
		data = data[8:]
	}
	if p.opcode != opAck {
		if len(data) < 4 {
			return p, short
		}
		p.id = binary.BigEndian.Uint32(data)
		p.payload = data[4:]
	}
	return p, nil
}

// maxEarly is how far ahead of the next packet one may be and still be kept.
// OpenVPN itself has at most 12 on their way; without a limit, a hostile
// server could make us hold as much as it can send.
const maxEarly = 64

// Conn is a connection on which TLS bytes are written and read.
type Conn struct {
	net.Conn // the TCP or UDP connection underneath
	stream   bool
	protect  *Protection // nil: control packets are not protected

	session, remote [8]byte
	sendID, nextID  uint32            // our next packet ID, and theirs expected
	received        []uint32          // the last few IDs of theirs, to acknowledge
	unacked         map[uint32]packet // ours not yet acknowledged
	early           map[uint32][]byte // theirs that arrived out of order
	buffer          []byte            // TLS bytes ready to be read
	deadline        time.Time
	keyAgain        bool          // the next packet of ours has to carry the sealed key
	answered        bool          // some TLS bytes have arrived
	sent            time.Time     // when TLS bytes were last sent
	resend, giveUp  time.Duration // the UDP waits, see udppace
}

// Connect opens the control channel on a new connection. stream is true for
// TCP, and protect how the server protects control packets (nil: not at
// all). The deadline for the whole exchange is the given time from now.
func Connect(conn net.Conn, stream bool, timeout time.Duration, protect *Protection) (*Conn, error) {
	if protect != nil {
		own := *protect // each connection counts its own packets
		own.replayID = 0
		if own.sealed != nil {
			own.replayID = canSendAgain
		}
		protect = &own
	}
	c := &Conn{Conn: conn, stream: stream, protect: protect, unacked: map[uint32]packet{}, early: map[uint32][]byte{},
		deadline: time.Now().Add(timeout)}
	c.resend, c.giveUp = udppace.Pace(udppace.MaxResend) // the longest, until the round trip is known
	if _, err := rand.Read(c.session[:]); err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(c.deadline); err != nil {
		return nil, err
	}
	started := time.Now()
	reset := byte(opHardResetClient)
	if protect != nil && protect.sealed != nil {
		reset = opHardResetClientV3
	}
	if err := c.sendReliably(reset, nil); err != nil {
		return nil, err
	}
	for {
		p, err := c.receive()
		if err != nil {
			return nil, fmt.Errorf("%w (%w)", ErrNoReply, err) // so that a timeout can be told from a refusal
		}
		if p.opcode != opHardResetServer {
			continue
		}
		// If the opening packet had to be resent this is too long, which
		// errs on the side of waiting longer.
		c.resend, c.giveUp = udppace.Pace(time.Since(started))
		c.remote = p.session
		c.received = []uint32{p.id}
		c.nextID = p.id + 1
		c.keyAgain = protect != nil && protect.sealed != nil && wantsKeyAgain(p.payload)
		delete(c.unacked, 0)
		return c, nil
	}
}

// sendReliably sends a packet with the next ID and keeps it until it is
// acknowledged.
func (c *Conn) sendReliably(opcode byte, payload []byte) error {
	p := packet{opcode: opcode, session: c.session, acks: c.received, remote: c.remote, id: c.sendID, payload: payload}
	c.sendID++
	c.unacked[p.id] = p
	return c.send(p)
}

func (c *Conn) send(p packet) error {
	data := c.protect.wrap(p.bytes())
	if c.stream {
		data = append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
	}
	_, err := c.Conn.Write(data)
	return err
}

// receive reads one packet. Over UDP it resends what is unacknowledged each
// time nothing arrives for a while, until the deadline.
func (c *Conn) receive() (packet, error) {
	if c.stream {
		var length [2]byte
		if _, err := io.ReadFull(c.Conn, length[:]); err != nil {
			return packet{}, err
		}
		data := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(c.Conn, data); err != nil {
			return packet{}, err
		}
		plain, err := c.protect.unwrap(data)
		if err != nil {
			return packet{}, err
		}
		return parse(plain)
	}
	data := make([]byte, 4096)
	resend, giveUp := c.resend, c.giveUp
	if resend == 0 { // a Conn not made by Connect: the longest waits
		resend, giveUp = udppace.Pace(udppace.MaxResend)
	}
	for {
		wait := time.Now().Add(resend)
		end := c.deadline
		if !c.answered && !c.sent.IsZero() {
			if quiet := c.sent.Add(giveUp); end.IsZero() || quiet.Before(end) {
				end = quiet
			}
		}
		if !end.IsZero() && end.Before(wait) {
			wait = end
		}
		if err := c.Conn.SetReadDeadline(wait); err != nil {
			return packet{}, err
		}
		n, err := c.Conn.Read(data)
		if err == nil {
			plain, err := c.protect.unwrap(data[:n])
			if err != nil {
				continue // not from the server we are talking to
			}
			p, err := parse(plain)
			if err != nil {
				continue // nor is this: anyone can send a UDP packet
			}
			return p, nil
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) || (!end.IsZero() && !time.Now().Before(end)) {
			return packet{}, err
		}
		for _, p := range c.unacked {
			if err := c.send(p); err != nil {
				return packet{}, err
			}
		}
	}
}

// Write sends TLS bytes, in as many packets as needed.
func (c *Conn) Write(data []byte) (int, error) {
	c.sent = time.Now()
	for sent := 0; sent < len(data); {
		opcode, size := byte(opControl), maxPayload
		if c.keyAgain {
			opcode, size, c.keyAgain = opControlWithKey, maxPayloadWithKey, false
		}
		size = min(size, len(data)-sent)
		if err := c.sendReliably(opcode, data[sent:sent+size]); err != nil {
			return sent, err
		}
		sent += size
	}
	return len(data), nil
}

// Read returns the server's TLS bytes, in order, acknowledging each packet.
func (c *Conn) Read(into []byte) (int, error) {
	for len(c.buffer) == 0 {
		p, err := c.receive()
		if err != nil {
			return 0, err
		}
		if p.session != c.remote {
			continue
		}
		for _, ack := range p.acks {
			delete(c.unacked, ack)
		}
		if p.opcode != opControl && p.opcode != opHardResetServer {
			continue
		}
		if p.id >= c.nextID && p.id-c.nextID >= maxEarly {
			continue // never acknowledged, so an honest server sends it again
		}
		c.received = append(c.received, p.id)
		if len(c.received) > 4 {
			c.received = c.received[len(c.received)-4:]
		}
		if err := c.send(packet{opcode: opAck, session: c.session, acks: []uint32{p.id}, remote: c.remote}); err != nil {
			return 0, err
		}
		if p.opcode == opControl && p.id >= c.nextID {
			c.early[p.id] = append([]byte(nil), p.payload...)
		}
		for payload, found := c.early[c.nextID]; found; payload, found = c.early[c.nextID] {
			c.buffer = append(c.buffer, payload...)
			delete(c.early, c.nextID)
			c.nextID++
			c.answered = true
		}
	}
	n := copy(into, c.buffer)
	c.buffer = c.buffer[n:]
	return n, nil
}

// SetDeadline and SetReadDeadline keep the deadline here too, as receive
// uses shorter ones while waiting to resend.
func (c *Conn) SetDeadline(t time.Time) error {
	c.deadline = t
	return c.Conn.SetDeadline(t)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.deadline = t
	return c.Conn.SetReadDeadline(t)
}
