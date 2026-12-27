package dtls

// This file is a connection that lets the TLS scanner talk DTLS.
//
// DTLS is TLS over UDP. The messages are the same, but the packaging
// differs, so the TLS scanner (protocols/tlsscan), which builds a TLS
// ClientHello and reads TLS records, is put in front of a connection that
// translates in both directions:
//
//	scanner writes  a TLS record holding a ClientHello
//	we send         the same ClientHello as DTLS: other version numbers, an
//	                extra "cookie" field, and the DTLS record and handshake
//	                headers (which number the packets and cut long messages
//	                into pieces that fit in one UDP packet)
//
//	server sends    DTLS records, perhaps in pieces, perhaps repeated
//	we give back    the same handshake messages as TLS records, whole
//
// Nothing here completes a handshake. As in the TCP scan, we send a
// ClientHello, read the server's first answer and stop.
//
// The version numbers differ because DTLS counts down from "TLS 1.1 is DTLS
// 1.0":
//
//	TLS 1.1 (0x0302)  is DTLS 1.0 (0xFEFF)
//	TLS 1.2 (0x0303)  is DTLS 1.2 (0xFEFD)
//	TLS 1.3 (0x0304)  is DTLS 1.3 (0xFEFC)
//
// There is no DTLS 1.1, and nothing equals TLS 1.0, so the scanner's TLS 1.0
// test is refused here (and then dropped from the DTLS report).
//
// A DTLS server may first answer with a HelloVerifyRequest holding a
// "cookie": proof that the client's address is real, so the server need not
// keep state for forged ones. We then send the same ClientHello again with
// the cookie. The scanner never sees this.
//
// Messages are read from RFC 6347 (DTLS 1.2) and RFC 9147 (DTLS 1.3).

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/clavesight/clavesight/internal/scan/protocols/udppace"
)

// TLS and DTLS numbers used here.
const (
	recordAlert       = 21
	alertFatal        = 2
	alertUserCanceled = 90
	recordHandshake   = 22

	handshakeClientHello        = 1
	handshakeHelloVerifyRequest = 3

	tlsVersion11 = 0x0302
	tlsVersion12 = 0x0303
	tlsVersion13 = 0x0304

	dtlsVersion10 = 0xFEFF
	dtlsVersion12 = 0xFEFD
	dtlsVersion13 = 0xFEFC

	extensionSupportedVersions = 43

	// dtlsRecordHeader is type, version, epoch, sequence number and length.
	dtlsRecordHeader = 13
	// dtlsHandshakeHeader is type, length, message number, fragment offset
	// and fragment length.
	dtlsHandshakeHeader = 12

	// fragmentSize is the most handshake bytes put in one UDP packet. Real
	// networks carry about 1400, and the headers use some.
	fragmentSize = 1000

	// maxMessage is the largest handshake message gathered, as in the TLS
	// scanner: a longer one is not a real server.
	maxMessage = 1 << 20

	// maxGathering is the most handshake bytes being put together at one
	// time, over all messages. Each message says how long it will be, and
	// room for all of it is set aside when its first piece arrives, so
	// without a limit a few hundred tiny pieces each claiming a long
	// message would make us set aside gigabytes. A real server's first
	// messages, even with a long certificate chain, fit easily.
	maxGathering = 2 * maxMessage
)

var (
	errVersionNotDTLS = errors.New("this TLS version has no DTLS equivalent")
	errBadHello       = errors.New("not a ClientHello this connection can translate")
)

// conn translates between the scanner's TLS and the server's DTLS. Only one
// ClientHello is sent on a connection, as the scanner does.
type conn struct {
	net.Conn // the UDP socket

	deadline time.Time

	// What was sent, kept to send again: the ClientHello's parts before and
	// after the cookie, as handshake body bytes.
	before, after []byte
	cookie        []byte
	sentWith      time.Time // when the ClientHello was last sent
	sentFresh     time.Time // when it was last sent for the first time (not a resend)
	resends       int
	messageSeq    uint16 // the number of the ClientHello last sent
	recordSeq     uint64 // the DTLS record sequence number for the next record

	// What was received. pieces holds the handshake messages being put
	// together, by message number; next is the number due next to be given
	// to the scanner (known once the ServerHello is whole: it is not always
	// the number of our ClientHello), and ready the TLS records waiting to
	// be read.
	pieces  map[uint16]*message
	next    uint16
	started bool
	ready   []byte
	got     bool // something has come back, so resending is over

	// answered is set when a DTLS record has come back at all, so the
	// scanner can tell "no DTLS here" from "DTLS, but none of our offers".
	answered *atomic.Bool

	// How long to wait before sending the ClientHello again, and before
	// giving up on a server that has said nothing, from the shortest round
	// trip seen so far on any connection of this scan (roundTrip, in
	// nanoseconds, 0 if none yet). See udppace.
	roundTrip      *atomic.Int64
	resend, giveUp time.Duration
	measured       bool // this connection has measured the round trip
	retried        bool // a DTLS 1.3 request for a cookie has been answered

	// encrypted is for DTLS 1.3's encrypted records (encrypted.go).
	encrypted encrypted
}

// message is one handshake message being put together from fragments.
type message struct {
	kind   byte
	length int
	body   []byte
	have   []bool // which bytes have arrived, so repeats do no harm
	count  int    // how many bytes have arrived
}

// add puts one piece of the message in its place.
func (m *message) add(offset int, data []byte) {
	for i, b := range data {
		if !m.have[offset+i] {
			m.body[offset+i], m.have[offset+i] = b, true
			m.count++
		}
	}
}

// fragment is one piece of a handshake message, as a DTLS record holds it.
type fragment struct {
	kind   byte
	number uint16 // the message's number
	length int    // of the whole message
	offset int    // where this piece goes in it
	data   []byte
}

// readFragment reads the piece at the start of a record's payload, which is at least a
// header long. ok is false if it is damaged.
func readFragment(payload []byte) (piece fragment, rest []byte, ok bool) {
	piece = fragment{
		kind:   payload[0],
		length: int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3]),
		number: uint16(payload[4])<<8 | uint16(payload[5]),
		offset: int(payload[6])<<16 | int(payload[7])<<8 | int(payload[8]),
	}
	end := dtlsHandshakeHeader + (int(payload[9])<<16 | int(payload[10])<<8 | int(payload[11]))
	if len(payload) < end || piece.offset+end-dtlsHandshakeHeader > piece.length {
		return fragment{}, nil, false
	}
	piece.data = payload[dtlsHandshakeHeader:end]
	return piece, payload[end:], true
}

func newConn(udp net.Conn, answered *atomic.Bool, roundTrip *atomic.Int64) *conn {
	c := &conn{Conn: udp, pieces: map[uint16]*message{}, answered: answered, roundTrip: roundTrip}
	// Until a round trip has been measured, wait as long as for a far
	// server: a refused offer then costs the longest wait, once.
	known := time.Duration(roundTrip.Load())
	if known == 0 {
		known = udppace.MaxResend
	}
	c.resend, c.giveUp = udppace.Pace(known)
	return c
}

// SetDeadline and SetReadDeadline keep the deadline here as well, because
// Read waits for shorter times to resend.
func (c *conn) SetDeadline(t time.Time) error {
	c.deadline = t
	return c.Conn.SetDeadline(t)
}

func (c *conn) SetReadDeadline(t time.Time) error {
	c.deadline = t
	return c.Conn.SetReadDeadline(t)
}

// Write takes one TLS record holding a ClientHello and sends it as DTLS.
func (c *conn) Write(record []byte) (int, error) {
	if len(record) < 9 || record[0] != recordHandshake || record[5] != handshakeClientHello {
		return 0, errBadHello
	}
	body := record[9:]
	before, after, err := splitClientHello(body)
	if err != nil {
		return 0, err
	}
	c.before, c.after = before, after
	c.sentFresh = time.Now()
	if err := c.sendHello(); err != nil {
		return 0, err
	}
	return len(record), nil
}

// splitClientHello turns a TLS ClientHello body into the two halves of a
// DTLS one, either side of the cookie, changing the version numbers.
func splitClientHello(body []byte) (before, after []byte, err error) {
	// version(2) random(32) session id(1+n) | suites(2+n) compression(1+n) extensions(2+n)
	if len(body) < 35 {
		return nil, nil, errBadHello
	}
	clientVersion := uint16(body[0])<<8 | uint16(body[1])
	sessionEnd := 35 + int(body[34])
	if len(body) < sessionEnd+2 {
		return nil, nil, errBadHello
	}

	// The part after the cookie, with TLS 1.3's version list changed.
	after = append([]byte(nil), body[sessionEnd:]...)
	isTLS13, err := rewriteSupportedVersions(after, tlsVersion13, dtlsVersion13)
	if err != nil {
		return nil, nil, err
	}

	var version uint16
	switch {
	case isTLS13, clientVersion == tlsVersion12:
		version = dtlsVersion12
	case clientVersion == tlsVersion11:
		version = dtlsVersion10
	default:
		return nil, nil, errVersionNotDTLS
	}
	before = append([]byte(nil), body[:sessionEnd]...)
	before[0], before[1] = byte(version>>8), byte(version)
	if isTLS13 {
		// TLS 1.3 sends a made-up session id, to look like TLS 1.2. DTLS 1.3 must send none
		// (RFC 9147, section 5.3): with one, OpenSSL 4.1.1 makes keys that nobody else does
		// after it has asked for a cookie.
		before = append(before[:34], 0)
	}
	return before, after, nil
}

// rewriteSupportedVersions finds the supported_versions extension in the
// part of a ClientHello that starts at its cipher suites, and changes the
// version "from" to "to" in place. found says whether it held "from".
func rewriteSupportedVersions(data []byte, from, to uint16) (found bool, err error) {
	// suites(2+n) compression(1+n) extensions(2+n)
	if len(data) < 2 {
		return false, errBadHello
	}
	at := 2 + int(data[0])<<8 + int(data[1])
	if len(data) < at+1 {
		return false, errBadHello
	}
	at += 1 + int(data[at])
	if len(data) < at+2 {
		return false, nil // no extensions: an old hello
	}
	length := int(data[at])<<8 | int(data[at+1])
	if len(data) < at+2+length {
		return false, errBadHello
	}
	extensions := data[at+2 : at+2+length]
	for len(extensions) >= 4 {
		kind := int(extensions[0])<<8 | int(extensions[1])
		size := int(extensions[2])<<8 | int(extensions[3])
		if len(extensions) < 4+size {
			return false, errBadHello
		}
		if kind == extensionSupportedVersions && size >= 1 {
			// A 1-byte length, then the versions, two bytes each.
			list := extensions[5 : 4+size]
			for i := 0; i+1 < len(list); i += 2 {
				if uint16(list[i])<<8|uint16(list[i+1]) == from {
					list[i], list[i+1] = byte(to>>8), byte(to)
					found = true
				}
			}
		}
		extensions = extensions[4+size:]
	}
	return found, nil
}

// helloBody is the ClientHello's body, with the cookie we hold.
func (c *conn) helloBody() []byte {
	body := append(append(append([]byte(nil), c.before...), byte(len(c.cookie))), c.cookie...)
	return append(body, c.after...)
}

// sendHello sends the ClientHello with the cookie we hold (none at first),
// in as many packets as it takes.
func (c *conn) sendHello() error {
	body := c.helloBody()
	for offset := 0; offset == 0 || offset < len(body); offset += fragmentSize {
		end := min(offset+fragmentSize, len(body))
		header := []byte{handshakeClientHello,
			byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body)),
			byte(c.messageSeq >> 8), byte(c.messageSeq),
			byte(offset >> 16), byte(offset >> 8), byte(offset),
			byte((end - offset) >> 16), byte((end - offset) >> 8), byte(end - offset)}
		payload := append(header, body[offset:end]...)

		// Records of a ClientHello say DTLS 1.0, whatever is asked for.
		record := []byte{recordHandshake, dtlsVersion10 >> 8, dtlsVersion10 & 0xff, 0, 0}
		for shift := 40; shift >= 0; shift -= 8 {
			record = append(record, byte(c.recordSeq>>shift))
		}
		c.recordSeq++
		record = append(record, byte(len(payload)>>8), byte(len(payload)))
		if _, err := c.Conn.Write(append(record, payload...)); err != nil {
			return err
		}
	}
	c.sentWith = time.Now()
	return nil
}

// Read gives the server's answer as TLS records.
func (c *conn) Read(into []byte) (int, error) {
	for len(c.ready) == 0 {
		if err := c.receive(); err != nil {
			return 0, err
		}
	}
	n := copy(into, c.ready)
	c.ready = c.ready[n:]
	return n, nil
}

// receive reads one UDP packet and turns what it holds into TLS records in
// c.ready, or sends the ClientHello again if it has been quiet too long, or
// gives up if the server has said nothing for long enough to have refused.
func (c *conn) receive() error {
	packet := make([]byte, 65535)
	for {
		wait := time.Now().Add(c.resend)
		if !c.deadline.IsZero() && c.deadline.Before(wait) {
			wait = c.deadline
		}
		if err := c.Conn.SetReadDeadline(wait); err != nil {
			return err
		}
		n, err := c.Conn.Read(packet)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) && (c.deadline.IsZero() || time.Now().Before(c.deadline)) {
				if c.got {
					continue // keep waiting for the rest until the deadline
				}
				if !time.Now().Before(c.sentFresh.Add(c.giveUp)) {
					return err // silence: most likely a refused offer
				}
				if c.resends >= 2 {
					continue
				}
				c.resends++
				if err := c.sendHello(); err != nil {
					return err
				}
				continue
			}
			return err
		}
		c.measureRoundTrip()
		if err := c.handlePacket(packet[:n]); err != nil {
			return err
		}
		if len(c.ready) > 0 {
			return nil
		}
	}
}

// measureRoundTrip notes how long the first packet took to come back after
// the first ClientHello, if that was not resent (a resend would make it look
// too long), and keeps the shortest seen on any connection of this scan.
func (c *conn) measureRoundTrip() {
	if c.measured || c.resends > 0 || c.roundTrip == nil {
		return
	}
	c.measured = true
	// Windows' clock can show that a very quick reply took no time at all,
	// and 0 means "not measured", so it counts as at least a millisecond.
	taken := max(time.Since(c.sentFresh), time.Millisecond)
	if known := c.roundTrip.Load(); known == 0 || int64(taken) < known {
		c.roundTrip.Store(int64(taken))
	}
}

// handlePacket reads the DTLS records in one UDP packet.
func (c *conn) handlePacket(packet []byte) error {
	for len(packet) > 0 {
		if isEncrypted13(packet) {
			var err error
			if packet, err = c.handleEncrypted(packet); err != nil {
				return err
			}
			continue
		}
		if len(packet) < dtlsRecordHeader {
			return nil
		}
		kind := packet[0]
		epoch := uint16(packet[3])<<8 | uint16(packet[4])
		length := int(packet[11])<<8 | int(packet[12])
		if kind < 20 || kind > 23 || len(packet) < dtlsRecordHeader+length {
			return nil // not a DTLS record (or cut short): ignore the rest
		}
		payload := packet[dtlsRecordHeader : dtlsRecordHeader+length]
		packet = packet[dtlsRecordHeader+length:]
		if kind == recordHandshake && epoch == 0 && length > 0 && payload[0] == handshakeClientHello {
			// Our own ClientHello, sent back by something that echoes what
			// it is sent. No server sends one, so this is no answer.
			continue
		}
		if c.answered != nil {
			c.answered.Store(true)
		}
		if epoch != 0 {
			continue // encrypted: after the part we read
		}
		switch kind {
		case recordAlert:
			if len(payload) >= 2 {
				c.got = true
				c.ready = append(c.ready, tlsRecord(recordAlert, payload[:2])...)
			}
		case recordHandshake:
			if err := c.handleHandshake(payload); err != nil {
				return err
			}
		}
	}
	return nil
}

// handleHandshake reads the handshake fragments in one DTLS record.
func (c *conn) handleHandshake(payload []byte) error {
	for len(payload) >= dtlsHandshakeHeader {
		piece, rest, ok := readFragment(payload)
		if !ok || piece.length > maxMessage {
			return nil // damaged: ignore the rest of the record
		}
		payload = rest
		kind, length, seq, offset, data := piece.kind, piece.length, piece.number, piece.offset, piece.data

		if kind == handshakeHelloVerifyRequest {
			if err := c.answerCookie(data); err != nil {
				return err
			}
			continue
		}
		c.got = true
		m := c.pieces[seq]
		if m == nil {
			if c.gathering()+length > maxGathering {
				return nil // too much at once: not a real server; ignore the rest
			}
			m = &message{kind: kind, length: length, body: make([]byte, length), have: make([]bool, length)}
			c.pieces[seq] = m
		}
		if m.kind != kind || m.length != length {
			continue // contradicts the first piece: ignore
		}
		m.add(offset, data)
		c.passOn()
	}
	return nil
}

// gathering is how many bytes the messages being put together will hold
// when complete.
func (c *conn) gathering() int {
	total := 0
	for _, m := range c.pieces {
		total += m.length
	}
	return total
}

// answerCookie sends the ClientHello again with the cookie a
// HelloVerifyRequest holds. A second request after that is not answered.
func (c *conn) answerCookie(data []byte) error {
	if len(data) < 3 || int(data[2]) > len(data)-3 {
		return nil
	}
	if c.cookie != nil {
		return nil // already did: a repeat of the request
	}
	c.cookie = append([]byte{}, data[3:3+int(data[2])]...)
	c.messageSeq++
	c.pieces = map[uint16]*message{}
	c.sentFresh = time.Now()
	c.resends = 0 // the new ClientHello gets its own resends
	return c.sendHello()
}

// helloRetryRequestRandom is the "random" that makes a ServerHello a
// HelloRetryRequest (RFC 8446, section 4.1.3).
var helloRetryRequestRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C}

// Extension numbers used here.
const (
	extensionCookie   = 44
	extensionKeyShare = 51
)

// cookieRequest says whether a ServerHello body is a HelloRetryRequest that
// asks only for a cookie (DTLS 1.3 servers may ask every client, to prove
// the address, as DTLS 1.2's HelloVerifyRequest does), and returns it. One
// that also asks for another key exchange group is left for the scanner,
// which counts it as the server accepting the offer.
func cookieRequest(body []byte) (cookie []byte, found bool) {
	// version(2) random(32) session id(1+n) suite(2) compression(1) extensions(2+n)
	if len(body) < 35 || !bytes.Equal(body[2:34], helloRetryRequestRandom) {
		return nil, false
	}
	at := 35 + int(body[34]) + 3
	if len(body) < at+2 {
		return nil, false
	}
	extensions := body[at+2:]
	if len(extensions) != int(body[at])<<8|int(body[at+1]) {
		return nil, false
	}
	for len(extensions) >= 4 {
		kind := int(extensions[0])<<8 | int(extensions[1])
		size := int(extensions[2])<<8 | int(extensions[3])
		if len(extensions) < 4+size {
			return nil, false
		}
		data := extensions[4 : 4+size]
		switch kind {
		case extensionKeyShare:
			return nil, false // asks for another group
		case extensionCookie:
			if len(data) >= 2 && int(data[0])<<8|int(data[1]) == len(data)-2 {
				cookie, found = data[2:], true
			}
		}
		extensions = extensions[4+size:]
	}
	return cookie, found
}

// answerCookieRequest sends the ClientHello again with the cookie in an
// extension, as DTLS 1.3 asks (the ClientHello's own cookie field stays
// empty). The ServerHello that comes next is the one the scanner reads.
func (c *conn) answerCookieRequest(cookie []byte) {
	c.retried = true
	c.encrypted.firstHello = c.helloBody()
	extension := append([]byte{byte(extensionCookie >> 8), byte(extensionCookie),
		byte((len(cookie) + 2) >> 8), byte(len(cookie) + 2), byte(len(cookie) >> 8), byte(len(cookie))}, cookie...)
	if after, ok := addExtension(c.after, extension); ok {
		c.after = after
		c.messageSeq++
		c.pieces = map[uint16]*message{}
		c.got = false // silence now means a refusal again
		c.sentFresh = time.Now()
		c.resends = 0
		c.sendHello()
	}
}

// addExtension puts an extension (type, length and data) at the end of the
// ClientHello part that starts at its cipher suites, and makes the
// extensions' length match.
func addExtension(after, extension []byte) ([]byte, bool) {
	// suites(2+n) compression(1+n) extensions(2+n)
	if len(after) < 2 {
		return nil, false
	}
	at := 2 + (int(after[0])<<8 | int(after[1]))
	if len(after) < at+1 {
		return nil, false
	}
	at += 1 + int(after[at])
	if len(after) < at+2 {
		return nil, false // no extensions at all
	}
	if len(after) != at+2+(int(after[at])<<8|int(after[at+1])) {
		return nil, false
	}
	result := append(append([]byte(nil), after...), extension...)
	size := len(result) - at - 2
	result[at], result[at+1] = byte(size>>8), byte(size)
	return result, true
}

// passOn gives the scanner each message that is complete and next in
// order.
func (c *conn) passOn() {
	if !c.started {
		// The first message to give is the ServerHello (or, for DTLS 1.3,
		// the HelloRetryRequest), whatever number the server gave it.
		for seq, m := range c.pieces {
			if m.kind == 2 && m.count >= m.length {
				if cookie, found := cookieRequest(m.body); found {
					if c.retried {
						// A repeat of the request, because our first
						// ClientHello was sent twice or the network
						// doubled a packet. A server asks only once
						// (RFC 8446, section 4.1.4), so the real
						// ServerHello is still to come.
						delete(c.pieces, seq)
						c.got = len(c.pieces) > 0
						continue
					}
					// Only a request for a cookie: answer it, and the
					// scanner gets the real ServerHello.
					c.encrypted.retryRequest = m.body
					c.answerCookieRequest(cookie)
					return
				}
				c.next, c.started = seq, true
			}
		}
		if !c.started {
			return
		}
	}
	for {
		m := c.pieces[c.next]
		if m == nil || m.count < m.length {
			return
		}
		delete(c.pieces, c.next)
		c.next++
		if m.kind == 2 {
			c.encrypted.serverHello = m.body
		}
		c.ready = append(c.ready, handshakeAsTLS(m.kind, m.body)...)
	}
}

// handshakeAsTLS writes a handshake message as TLS records, changing the
// version numbers in a ServerHello back to TLS ones.
func handshakeAsTLS(kind byte, body []byte) []byte {
	if kind == 2 { // ServerHello (or HelloRetryRequest)
		body = serverHelloToTLS(body)
	}
	message := append([]byte{kind, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	records := []byte{}
	for len(message) > 0 {
		chunk := message[:min(len(message), 16000)]
		message = message[len(chunk):]
		records = append(records, tlsRecord(recordHandshake, chunk)...)
	}
	return records
}

// tlsRecord wraps bytes in a TLS record header. The version is TLS 1.2's.
func tlsRecord(kind byte, payload []byte) []byte {
	return append([]byte{kind, 3, 3, byte(len(payload) >> 8), byte(len(payload))}, payload...)
}

// serverHelloToTLS changes a DTLS ServerHello into the TLS one the scanner
// understands: the version at the start, and in the supported_versions
// extension (which TLS 1.3 uses).
func serverHelloToTLS(body []byte) []byte {
	hello := append([]byte(nil), body...)
	if len(hello) < 38 {
		return hello
	}
	switch uint16(hello[0])<<8 | uint16(hello[1]) {
	case dtlsVersion10:
		hello[0], hello[1] = tlsVersion11>>8, tlsVersion11&0xff
	case dtlsVersion12:
		hello[0], hello[1] = tlsVersion12>>8, tlsVersion12&0xff
	}
	// version(2) random(32) session id(1+n) suite(2) compression(1) extensions(2+n)
	at := 35 + int(hello[34]) + 3
	if len(hello) < at+2 {
		return hello
	}
	length := int(hello[at])<<8 | int(hello[at+1])
	if len(hello) < at+2+length {
		return hello
	}
	extensions := hello[at+2 : at+2+length]
	for len(extensions) >= 4 {
		kind := int(extensions[0])<<8 | int(extensions[1])
		size := int(extensions[2])<<8 | int(extensions[3])
		if len(extensions) < 4+size {
			break
		}
		if kind == extensionSupportedVersions && size == 2 &&
			uint16(extensions[4])<<8|uint16(extensions[5]) == dtlsVersion13 {
			extensions[4], extensions[5] = tlsVersion13>>8, tlsVersion13&0xff
		}
		extensions = extensions[4+size:]
	}
	return hello
}

// describe is for error messages.
func (c *conn) String() string { return fmt.Sprintf("DTLS connection to %s", c.RemoteAddr()) }
