package tlsscan

// A made-up TLS server, for the servers Go's own TLS code cannot play: old
// ones (TLS 1.0, DHE, RSA key transport), ones that go by their own order,
// and ones that answer wrongly. It reads each ClientHello with its own code,
// picks from its lists, and sends back only the messages the scan reads. No
// handshake with it can finish.

import (
	"crypto/elliptic"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// scriptedServer says what the made-up server accepts, best first.
type scriptedServer struct {
	versions []uint16
	suites   []uint16 // for TLS 1.2 and older
	suites13 []uint16
	curves   []uint16 // for ECDHE in TLS 1.2 and older
	groups   []uint16 // for TLS 1.3
	schemes  []uint16
	// clientOrder makes it pick the first of the client's list that it
	// knows; otherwise it picks the first of its own.
	clientOrder bool
	prime       []byte            // for DHE
	chain       [][]byte          // the certificates it sends
	extensions  []uint16          // the extensions it agrees to, when asked
	alter       func(*helloReply) // changes a reply before it is sent
	// quiet picks the offers it says nothing to, keeping the connection open.
	quiet func(*clientOffer) bool
	// instead gives bytes to send in place of the answer (nil: none).
	instead func(*clientOffer) []byte
	// change changes the scanner before the scan.
	change func(*Scanner)
}

// clientOffer is what the made-up server read from a ClientHello.
type clientOffer struct {
	version                         uint16
	suites, groups, shares, schemes []uint16
	compression                     []byte
	extensions                      map[uint16][]byte
}

// helloReply is the answer it is about to send. A nil part is left out.
type helloReply struct {
	offer       *clientOffer
	version     uint16
	suite       uint16
	group       uint16 // TLS 1.3 only
	retry       bool   // TLS 1.3 only
	compression byte
	extensions  []uint16
	chain       [][]byte
	keyExchange []byte
}

func readOffer(conn net.Conn) (*clientOffer, bool) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil || header[0] != 22 {
		return nil, false
	}
	record := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(conn, record); err != nil {
		return nil, false
	}
	reader := &byteReader{data: record}
	reader.bytes(4)
	offer := &clientOffer{version: reader.uint16(), extensions: map[uint16][]byte{}}
	reader.bytes(32)
	reader.bytes(reader.uint8())
	offer.suites = readNumbers(&byteReader{data: reader.bytes(int(reader.uint16()))})
	offer.compression = reader.bytes(reader.uint8())
	extensions := &byteReader{data: reader.bytes(int(reader.uint16()))}
	for extensions.remaining() > 0 && !extensions.failed {
		id := extensions.uint16()
		offer.extensions[id] = extensions.bytes(int(extensions.uint16()))
	}
	// list reads an extension that holds one list, with a 2-byte length.
	list := func(id uint16) *byteReader {
		data := &byteReader{data: offer.extensions[id]}
		return &byteReader{data: data.bytes(int(data.uint16()))}
	}
	offer.groups = readNumbers(list(10))
	offer.schemes = readNumbers(list(13))
	for shares := list(51); shares.remaining() > 0 && !shares.failed; {
		offer.shares = append(offer.shares, shares.uint16())
		shares.bytes(int(shares.uint16()))
	}
	if versions := offer.extensions[43]; len(versions) >= 3 {
		offer.version = uint16(versions[1])<<8 | uint16(versions[2])
	}
	return offer, !reader.failed && !extensions.failed
}

// pick chooses from what both sides know, in the order the server goes by.
func (s *scriptedServer) pick(mine, offered []uint16) (uint16, bool) {
	first, second := mine, offered
	if s.clientOrder {
		first, second = offered, mine
	}
	for _, id := range first {
		if slices.Contains(second, id) {
			return id, true
		}
	}
	return 0, false
}

// answer works out the reply, or nil to refuse.
func (s *scriptedServer) answer(offer *clientOffer) *helloReply {
	if !slices.Contains(s.versions, offer.version) {
		return nil
	}
	reply := &helloReply{offer: offer, version: offer.version}
	for _, id := range s.extensions {
		if _, asked := offer.extensions[id]; asked {
			reply.extensions = append(reply.extensions, id)
		}
	}
	if slices.Contains(offer.compression, 1) {
		reply.compression = 1
	}

	scheme, canSign := s.pick(s.schemes, offer.schemes)
	if offer.version == tlsreport.VersionTLS13 {
		suite, suiteFound := s.pick(s.suites13, offer.suites)
		group, groupFound := s.pick(s.groups, offer.groups)
		reply.suite, reply.group, reply.retry = suite, group, !slices.Contains(offer.shares, group)
		if !suiteFound || !groupFound || (!reply.retry && !canSign) {
			return nil
		}
		return reply
	}

	// Leave out the suites it cannot use with this offer.
	curve, curveFound := s.pick(s.curves, offer.groups)
	usable := []uint16{}
	for _, id := range s.suites {
		suite, _ := tlsreport.FindLegacyCipherSuite(id)
		signs := suite.KeyExchange != "RSA" && offer.version == tlsreport.VersionTLS12
		if (suite.KeyExchange == "ECDHE" && !curveFound) || (signs && !canSign) {
			continue
		}
		usable = append(usable, id)
	}
	suite, found := s.pick(usable, offer.suites)
	if !found {
		return nil
	}
	reply.suite, reply.chain = suite, s.chain
	info, _ := tlsreport.FindLegacyCipherSuite(suite)
	switch info.KeyExchange {
	case "ECDHE":
		reply.keyExchange = append([]byte{3}, uint16Bytes(curve)...)
		reply.keyExchange = append(reply.keyExchange, withLength8(make([]byte, 65))...)
	case "DHE":
		reply.keyExchange = append(withLength16(s.prime), withLength16([]byte{2})...)
		reply.keyExchange = append(reply.keyExchange, withLength16(make([]byte, len(s.prime)))...)
	}
	if reply.keyExchange != nil && offer.version == tlsreport.VersionTLS12 {
		reply.keyExchange = append(reply.keyExchange, uint16Bytes(scheme)...)
		reply.keyExchange = append(reply.keyExchange, withLength16(make([]byte, 64))...)
	}
	return reply
}

// bytes writes the reply as one TLS record.
func (r *helloReply) bytes() []byte {
	message := func(kind byte, body []byte) []byte { return append([]byte{kind}, withLength24(body)...) }

	version := r.version
	extensions := []byte{}
	if version == tlsreport.VersionTLS13 {
		version = tlsreport.VersionTLS12
		extensions = append(extensions, extension(43, uint16Bytes(r.version))...)
		share := uint16Bytes(r.group)
		if !r.retry {
			share = append(share, withLength16(make([]byte, 32))...)
		}
		extensions = append(extensions, extension(51, share)...)
	}
	for _, id := range r.extensions {
		data := []byte{}
		if id == extensionRenegotiationInfo {
			data = []byte{0}
		}
		extensions = append(extensions, extension(id, data)...)
	}
	random := make([]byte, 32)
	if r.retry {
		random = helloRetryRequestRandom
	}
	hello := append(uint16Bytes(version), random...)
	hello = append(hello, 0) // no session id
	hello = append(hello, uint16Bytes(r.suite)...)
	hello = append(hello, r.compression)
	hello = append(hello, withLength16(extensions)...)
	flight := message(handshakeServerHello, hello)

	if r.version != tlsreport.VersionTLS13 {
		list := []byte{}
		for _, certificate := range r.chain {
			list = append(list, withLength24(certificate)...)
		}
		flight = append(flight, message(handshakeCertificate, withLength24(list))...)
		if r.keyExchange != nil {
			flight = append(flight, message(handshakeServerKeyExchange, r.keyExchange)...)
		}
		flight = append(flight, message(handshakeServerHelloDone, nil)...)
	}
	return append([]byte{22, 3, 3}, withLength16(flight)...)
}

// scan starts the made-up server and scans it.
func (s *scriptedServer) scan(t *testing.T) *tlsreport.Report {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				offer, ok := readOffer(conn)
				if !ok {
					return
				}
				if s.quiet != nil && s.quiet(offer) {
					_, _ = io.Copy(io.Discard, conn) // until the scanner gives up
					return
				}
				if s.instead != nil {
					if data := s.instead(offer); data != nil {
						_, _ = conn.Write(data)
						return
					}
				}
				reply := s.answer(offer)
				if reply == nil {
					_, _ = conn.Write(handshakeFailureAlert)
					return
				}
				if s.alter != nil {
					s.alter(reply)
				}
				_, _ = conn.Write(reply.bytes())
			}()
		}
	}()
	scanner := &Scanner{Address: listener.Addr().String(), Host: "old.test", Timeout: 2 * time.Second}
	if s.change != nil {
		s.change(scanner)
	}
	return scanner.Scan()
}

// oldServer is a server of about 2010: TLS 1.0 and 1.2, its own order, DHE
// with a 1024-bit prime (which starts with a zero byte, as some send it).
func oldServer(t *testing.T) *scriptedServer {
	key := newTestKey(t, elliptic.P384())
	prime := make([]byte, 129)
	prime[1] = 0x80
	return &scriptedServer{
		versions: []uint16{tlsreport.VersionTLS12, tlsreport.VersionTLS10},
		// AES-128 CBC with DHE, then ECDHE with AES-256 GCM, then RSA.
		suites:     []uint16{0x0033, 0xC02C, 0x002F},
		curves:     []uint16{0x0018, 0x0017},
		schemes:    []uint16{0x0503, 0x0203},
		prime:      prime,
		chain:      [][]byte{issue(t, "old.test", key, false, nil, nil).Raw},
		extensions: []uint16{extensionExtendedMasterSecret, extensionRenegotiationInfo, extensionSessionTicket, extensionEncryptThenMAC},
	}
}

// modernServer has only TLS 1.3, and its own order.
func modernServer() *scriptedServer {
	return &scriptedServer{
		versions: []uint16{tlsreport.VersionTLS13},
		suites13: []uint16{0x1303, 0x1301},
		groups:   []uint16{0x0018, 0x11EC, tlsreport.GroupX25519},
		schemes:  []uint16{0x0403, 0x0807},
	}
}

// suiteNames lists the suites found for one version, in the report's order.
func suiteNames(report *tlsreport.Report, version string) (names []string, preference string) {
	for _, listing := range report.CipherSuites {
		if listing.Version == version {
			for _, suite := range listing.Suites {
				names = append(names, suite.Name)
			}
			preference = listing.Preference
		}
	}
	return names, preference
}

// same checks a list exactly, order included.
func same(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n got %q\nwant %q", what, got, want)
	}
}

func hasProblem(report *tlsreport.Report, text string) bool {
	return strings.Contains(strings.Join(report.Problems, "\n"), text)
}
