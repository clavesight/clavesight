package openvpn

// This file reads OpenVPN clients in listening mode. It plays the server just far enough
// for the client to send its TLS ClientHello: it answers the client's "hard reset", and
// acknowledges each packet of the ClientHello, which tlsscan.ScanClient then reads.
//
// Nothing is remembered between packets: each time, the exchange is worked out again from
// all that the client has sent. Our own session ID is made from the client's for that.
//
// A client with a tls-auth or tls-crypt key can be read only with that key, and one with a
// key of its own (cryptv2.go) with that or its server's.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocol"
	"github.com/clavesight/clavesight/internal/scan/protocols/tlsscan"
)

// Listening reads the OpenVPN clients that connect in listening mode, over UDP or TCP.
type Listening struct {
	Key *Key // their key, or their server's; nil: none was given
}

var _ protocol.Keyed = Listening{}

func (Listening) Name() string { return Name }

// WithKey gives a reader of clients that use this key, a *Key.
func (Listening) WithKey(key any) protocol.Keyed {
	k, _ := key.(*Key)
	return Listening{Key: k}
}

// ClientsName, UDPPorts and PortReason: OpenVPN uses UDP unless it is told otherwise.
func (Listening) ClientsName() string { return "OpenVPN" }
func (Listening) UDPPorts() []string  { return []string{port} }
func (Listening) PortReason() string {
	return "guessed from the port number (OpenVPN uses UDP); use `--protocol NAME` to override"
}

// StartedBy tells an OpenVPN client over TCP by its first packet: a length of less than
// 256, then the opcode of a hard reset. A key sent along makes it longer (cryptv2.go).
func (Listening) StartedBy(first []byte) (detected string, yes bool) {
	yes = len(first) >= 3 && (first[0] == 0 && first[1] >= resetSize && first[2]>>3 == opHardResetClient ||
		first[0] >= 1 && first[0] <= (maxSealed+maxReset)>>8 && first[2]>>3 == opHardResetClientV3)
	return "detected from the client's first message (an OpenVPN reset)", yes
}

// An OpenVPN client speaks first.
func (Listening) SilentReason() string  { return "" }
func (Listening) SilentPorts() []string { return nil }

const (
	// resetSize is the size of a hard reset with no protection: opcode, session ID, no
	// acknowledgements, packet ID.
	resetSize = 14
	// maxReset is more than one with any protection, but for a key sent along.
	maxReset = 128

	// maxPackets is the most read of one client. A ClientHello takes two or three.
	maxPackets = 200

	// maxPacket is the longest packet read over TCP. OpenVPN's own are at most 1,300 or so.
	maxPacket = 4096
)

// exchange is what a client's packets amount to so far.
type exchange struct {
	protect *Protection // as the server uses it; nil: none
	client  [8]byte     // the client's session ID
	last    *packet     // the last packet, if it is one to answer
	hello   []byte      // the TLS bytes so far, in order
}

// errNotTheKey is for a client with another key.
var errNotTheKey = errors.New("the client's packets do not match the key given with --openvpn-key")

// errNotStart is for a packet that does not start an exchange, but may belong to one that
// is over.
var errNotStart = errors.New("the client's first packet is not the start of an OpenVPN connection")

// read works out the exchange from all the client's packets.
func (l Listening) read(packets [][]byte) (*exchange, error) {
	if len(packets) == 0 {
		return nil, errNotStart
	}
	first, ways, err := l.readReset(packets[0])
	if err != nil {
		return nil, err
	}
	// A tls-auth client that sends with the key's first half may expect answers with either.
	// If it asks again, the first answer was not to its liking: the other is tried.
	resets := 0
	for _, data := range packets[1:] {
		if len(data) > 0 && data[0]>>3 == opHardResetClient {
			resets++
		}
	}
	protect := ways[resets%len(ways)]
	e := &exchange{protect: protect, client: first.session, last: &first}
	pieces := map[uint32][]byte{}
	for _, data := range packets[1:] {
		e.last = nil
		plain, err := protect.unwrap(data)
		if err != nil {
			continue // not this client's: anyone can send a packet
		}
		p, err := parse(plain)
		if err != nil || p.session != e.client {
			continue
		}
		switch p.opcode {
		case opHardResetClient, opHardResetClientV3: // sent again
			e.last = &p
		case opControl:
			e.last = &p
			if _, known := pieces[p.id]; !known {
				pieces[p.id] = p.payload
			}
		}
	}
	for id := first.id + 1; pieces[id] != nil; id++ {
		e.hello = append(e.hello, pieces[id]...)
	}
	return e, nil
}

// readReset reads the client's first packet, and finds the ways in which its packets may be
// protected: one that is nil if they are not.
func (l Listening) readReset(data []byte) (first packet, ways []*Protection, err error) {
	if len(data) < resetSize {
		return packet{}, nil, errors.New("the client did not send OpenVPN's opening packet")
	}
	switch opcode := data[0] >> 3; {
	case opcode == opHardResetClientV3:
		way, err := l.Key.forServer(data)
		if err != nil {
			return packet{}, nil, err
		}
		plain, err := way.unwrap(data)
		if err != nil {
			return packet{}, nil, errNotTheKey
		}
		first, err := parse(plain)
		if err != nil {
			return packet{}, nil, err
		}
		return first, []*Protection{&way}, nil
	case opcode >= 3 && opcode <= 6, opcode == 9: // a key exchange or data under way
		return packet{}, nil, errNotStart
	case opcode != opHardResetClient:
		return packet{}, nil, errors.New("the client did not send OpenVPN's opening packet")
	}
	if len(data) == resetSize {
		if p, err := parse(data); err == nil && len(p.acks) == 0 {
			return p, []*Protection{nil}, nil
		}
	}
	if l.Key == nil || l.Key.server != nil || l.Key.sealed != nil {
		return packet{}, nil, errors.New("the client protects its packets with a tls-auth or tls-crypt key: give that key with --openvpn-key FILE")
	}
	for _, way := range Protections(l.Key) {
		way := way.reversed() // the list is for a client
		if plain, err := way.unwrap(data); err == nil {
			if p, err := parse(plain); err == nil {
				first, ways = p, append(ways, &way)
			}
		}
	}
	if len(ways) > 0 {
		return first, ways, nil
	}
	return packet{}, nil, errNotTheKey
}

// answer writes one of our packets. number is how many we sent before it: protection has
// each packet numbered.
func (e *exchange) answer(p packet, number int) []byte {
	ours := sha256.Sum256(append([]byte("clavesight"), e.client[:]...))
	copy(p.session[:], ours[:])
	p.remote = e.client
	protect := e.protect
	if protect != nil {
		own := *protect
		own.replayID = uint32(number)
		protect = &own
	}
	return protect.wrap(p.bytes())
}

// Gather answers the client's last packet, and says whether its ClientHello is whole. The
// message is the packets as TCP carries them, each with its length in front.
func (l Listening) Gather(packets [][]byte) (message []byte, state protocol.Gathered, reply []byte) {
	for _, p := range packets {
		message = append(binary.BigEndian.AppendUint16(message, uint16(len(p))), p...)
	}
	e, err := l.read(packets)
	if errors.Is(err, errNotStart) {
		return nil, protocol.GatheredNothing, nil
	}
	if err != nil {
		return message, protocol.GatheredWhole, nil // ReadDatagram says why
	}
	if e.last != nil {
		p := packet{opcode: opAck, acks: []uint32{e.last.id}}
		if e.last.opcode != opControl {
			p.opcode = opHardResetServer
		}
		reply = e.answer(p, len(packets)-1)
	}
	if tlsscan.HelloIsWhole(e.hello) || len(packets) >= maxPackets {
		return message, protocol.GatheredWhole, reply
	}
	return message, protocol.GatheredPart, reply
}

// Conversation is the client's session ID, which is never encrypted.
func (Listening) Conversation(message []byte) string {
	if len(message) < 2+headerSize {
		return ""
	}
	return string(message[3 : 2+headerSize])
}

// ReadDatagram reads the ClientHello in the message that Gather made, and gives the packet
// that refuses the client.
func (l Listening) ReadDatagram(report *netreport.Client, message []byte) (reply []byte) {
	packets := [][]byte{}
	for len(message) >= 2 {
		size := int(binary.BigEndian.Uint16(message))
		if len(message) < 2+size {
			break
		}
		packets = append(packets, message[2:2+size])
		message = message[2+size:]
	}
	e, err := l.read(packets)
	if err != nil {
		report.Problems = append(report.Problems, err.Error())
		return nil
	}
	if e.protect != nil {
		report.ProtocolDetection += "; the client uses " + e.protect.Name
	}
	var refusal bytes.Buffer
	report.TLS = tlsscan.ScanClient(bytes.NewReader(e.hello), &refusal)
	if refusal.Len() == 0 {
		return nil
	}
	return e.answer(packet{opcode: opControl, id: 1, payload: refusal.Bytes()}, len(packets))
}

// ReadClient reads a client over TCP.
func (l Listening) ReadClient(report *netreport.Client, in *bufio.Reader, out io.Writer) {
	send := func(p []byte) {
		if p != nil { // errors do not matter: the next read finds that the client has gone
			_, _ = out.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...))
		}
	}
	packets := [][]byte{}
	for {
		var length [2]byte
		if _, err := io.ReadFull(in, length[:]); err != nil {
			report.Problems = append(report.Problems, fmt.Sprintf("the client's ClientHello did not arrive: %v", err))
			return
		}
		size := int(binary.BigEndian.Uint16(length[:]))
		if size > maxPacket {
			report.Problems = append(report.Problems, fmt.Sprintf("the client sent an implausibly long packet (%d bytes)", size))
			return
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(in, data); err != nil {
			report.Problems = append(report.Problems, fmt.Sprintf("a packet was cut short: %v", err))
			return
		}
		packets = append(packets, data)
		message, state, reply := l.Gather(packets)
		send(reply)
		switch state {
		case protocol.GatheredWhole:
			send(l.ReadDatagram(report, message))
			return
		case protocol.GatheredNothing:
			report.Problems = append(report.Problems, errNotStart.Error())
			return
		}
	}
}
