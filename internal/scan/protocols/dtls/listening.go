package dtls

// This file reads DTLS clients in listening mode. It is conn.go the other way round: the
// client's ClientHello is put together from the DTLS records it came in, written again as
// a TLS one, and read by the TLS scanner (tlsscan.ScanClient).
//
// A ClientHello with a post-quantum key share does not fit in one UDP packet, so the
// listener gathers a client's packets until Gather says that the message is whole.
// Each record says how long it is, so the packets are simply put one after another.
//
// A DTLS server may first ask a client for a cookie. That is not done here: the first
// ClientHello already says all there is to report.

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocol"
	"github.com/clavesight/clavesight/internal/scan/protocols/tlsscan"
)

// Listening reads the DTLS clients that connect in listening mode. It holds nothing.
type Listening struct{}

var _ protocol.DatagramGatherer = Listening{}

func (Listening) Name() string { return netreport.ProtocolDTLS }

// ClientsName, UDPPorts and PortReason say when listening mode expects DTLS clients. Of
// the ports DTLS uses, only CoAP's is assumed to be DTLS: on the others (2083, 10161) a
// TLS client over TCP is as likely.
func (Listening) ClientsName() string { return "DTLS" }
func (Listening) UDPPorts() []string  { return []string{"5684"} }
func (Listening) PortReason() string {
	return "guessed from the port number (CoAP over DTLS uses UDP); use `--protocol NAME` to override"
}

// maxClientHello is the longest ClientHello put together, as for TLS clients.
const maxClientHello = 131072

var (
	errCutShort = errors.New("part of the ClientHello did not arrive")
	errNoHello  = errors.New("the packets hold no ClientHello")
)

// Gather puts the client's packets one after another, and says whether they hold its whole
// ClientHello.
func (Listening) Gather(datagrams [][]byte) (message []byte, state protocol.Gathered, reply []byte) {
	message = bytes.Join(datagrams, nil)
	_, err := gatherHello(message)
	switch {
	case errors.Is(err, errCutShort):
		return message, protocol.GatheredPart, nil
	case errors.Is(err, errNoHello):
		// DTLS, but nothing to report: such as the "goodbye" of a client that was refused.
		return nil, protocol.GatheredNothing, nil
	}
	return message, protocol.GatheredWhole, nil // or it never will be: ReadDatagram says why
}

// Conversation is the ClientHello's random number, which a client keeps when it sends the
// message again.
func (Listening) Conversation(datagrams []byte) string {
	hello, err := gatherHello(datagrams)
	if err != nil || len(hello) < 34 {
		return ""
	}
	return string(hello[2:34])
}

// ReadDatagram reads the client's ClientHello, and gives the alert that refuses it.
func (Listening) ReadDatagram(report *netreport.Client, datagrams []byte) (reply []byte) {
	hello, err := gatherHello(datagrams)
	if err == nil {
		hello, err = clientHelloToTLS(hello)
	}
	if err != nil {
		report.TLS = tlsscan.ScanClient(failing{err}, io.Discard)
		return nil
	}
	report.TLS = tlsscan.ScanClient(bytes.NewReader(handshakeAsTLS(handshakeClientHello, hello)), io.Discard)
	tlsscan.ConvertClientToDTLS(report.TLS)
	return refusal
}

// refusal is a DTLS alert record: DTLS 1.2, the first record of the first epoch, "fatal",
// 40 (handshake_failure).
var refusal = []byte{recordAlert, dtlsVersion12 >> 8, dtlsVersion12 & 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, alertFatal, 40}

// failing is a reader with nothing but the reason why.
type failing struct{ why error }

func (f failing) Read([]byte) (int, error) { return 0, f.why }

// gatherHello puts together the first ClientHello in DTLS records. The error is
// errCutShort if more of it may come, and errNoHello if the records are of other kinds.
func gatherHello(records []byte) ([]byte, error) {
	var hello *message
	var number uint16
	for len(records) > 0 {
		// type(1) version(2) epoch(2) number(6) length(2); every version starts 0xFE
		if len(records) < dtlsRecordHeader || records[0] < 20 || records[0] > 23 || records[1] != 0xFE {
			if hello != nil {
				break // what came first counts
			}
			return nil, fmt.Errorf("the client did not send DTLS (it starts % x)", records[:min(len(records), 5)])
		}
		kind, encrypted := records[0], records[3] != 0 || records[4] != 0
		length := int(records[11])<<8 | int(records[12])
		if len(records) < dtlsRecordHeader+length {
			return nil, errors.New("the client sent a DTLS record that is cut short")
		}
		payload := records[dtlsRecordHeader : dtlsRecordHeader+length]
		records = records[dtlsRecordHeader+length:]
		if kind != recordHandshake || encrypted {
			continue
		}
		for len(payload) >= dtlsHandshakeHeader {
			piece, rest, ok := readFragment(payload)
			if !ok {
				break
			}
			payload = rest
			if piece.kind != handshakeClientHello {
				continue
			}
			if piece.length > maxClientHello {
				return nil, fmt.Errorf("the client's ClientHello is implausibly long (%d bytes)", piece.length)
			}
			if hello == nil {
				hello = &message{kind: piece.kind, length: piece.length, body: make([]byte, piece.length), have: make([]bool, piece.length)}
				number = piece.number
			}
			if piece.number == number && piece.length == hello.length {
				hello.add(piece.offset, piece.data)
			}
		}
	}
	switch {
	case hello == nil:
		return nil, errNoHello
	case hello.count < hello.length:
		return nil, errCutShort
	}
	return hello.body, nil
}

// clientHelloToTLS writes a DTLS ClientHello as a TLS one: without its cookie, and with
// TLS's version numbers. It undoes splitClientHello.
func clientHelloToTLS(body []byte) ([]byte, error) {
	// version(2) random(32) session id(1+n) cookie(1+n) | suites(2+n) and on
	if len(body) < 35 {
		return nil, errBadHello
	}
	sessionEnd := 35 + int(body[34])
	if len(body) < sessionEnd+1 {
		return nil, errBadHello
	}
	after := sessionEnd + 1 + int(body[sessionEnd])
	if len(body) < after {
		return nil, errBadHello
	}
	hello := append(bytes.Clone(body[:sessionEnd]), body[after:]...)
	for _, version := range [][2]uint16{{dtlsVersion10, tlsVersion11}, {dtlsVersion12, tlsVersion12}, {dtlsVersion13, tlsVersion13}} {
		if uint16(body[0])<<8|uint16(body[1]) == version[0] {
			hello[0], hello[1] = byte(version[1]>>8), byte(version[1])
		}
		if _, err := rewriteSupportedVersions(hello[sessionEnd:], version[0], version[1]); err != nil {
			return nil, err
		}
	}
	return hello, nil
}
