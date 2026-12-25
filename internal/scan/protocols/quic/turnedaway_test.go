package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// turningAway starts a server that refuses every connection as a whole.
func turningAway(t *testing.T) string {
	t.Helper()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, client, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			if isOpening(buffer[:n]) {
				_, _ = server.WriteTo(connectionRefused(buffer[:n]), client)
			}
		}
	}()
	return server.LocalAddr().String()
}

// isOpening says whether a packet is one a client opens a connection with: an
// Initial packet, always at least 1,200 bytes long (RFC 9000, section 14.1).
func isOpening(packet []byte) bool {
	return len(packet) >= 1200 && packet[0]&0xF0 == 0xC0
}

// connectionRefused is the one packet a server answers a client's opening
// packet with to turn it away: an Initial packet with a CONNECTION_CLOSE frame.
// Its keys come from the identifier the client chose (RFC 9001, section 5).
func connectionRefused(opening []byte) []byte {
	chosen := opening[6 : 6+int(opening[5])]
	rest := opening[6+len(chosen):]
	client := rest[1 : 1+int(rest[0])]

	salt, _ := hex.DecodeString("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
	secret, _ := hkdf.Extract(sha256.New, chosen, salt)
	expand := func(from []byte, label string, length int) []byte {
		info := append([]byte{0, byte(length), byte(6 + len(label))}, "tls13 "+label+"\x00"...)
		key, _ := hkdf.Expand(sha256.New, from, string(info), length)
		return key
	}
	server := expand(secret, "server in", 32)
	block, _ := aes.NewCipher(expand(server, "quic key", 16))
	sealer, _ := cipher.NewGCM(block)
	nonce := expand(server, "quic iv", 12) // packet number 0 leaves it as it is

	frame := make([]byte, 32)             // the rest is padding
	copy(frame, []byte{0x1C, 0x02, 0, 0}) // CONNECTION_CLOSE, CONNECTION_REFUSED, no frame type, no reason
	const numberLength = 4
	header := []byte{0xC0 | numberLength - 1, 0, 0, 0, 1} // Initial, version 1
	header = append(append(header, byte(len(client))), client...)
	header = append(header, 4, 1, 2, 3, 4) // the server's own identifier
	header = append(header, 0)             // no token
	header = binary.BigEndian.AppendUint16(header, 0x4000|uint16(numberLength+len(frame)+sealer.Overhead()))
	number := len(header)
	header = append(header, 0, 0, 0, 0)
	packet := sealer.Seal(header, nonce, frame, header)

	// Hide the first byte's low bits and the packet number.
	hide, _ := aes.NewCipher(expand(server, "quic hp", 16))
	mask := make([]byte, 16)
	hide.Encrypt(mask, packet[number+4:number+20])
	packet[0] ^= mask[0] & 0x0F
	for i := range numberLength {
		packet[number+i] ^= mask[1+i]
	}
	return packet
}

// inFrontOf passes packets on, each new connection (counted from 0) to the
// server that choose gives. A scan makes its connections one after another:
// the first offers everything, the next three ask for one service each, and
// the rest offer one group each, in the order of groups.
func inFrontOf(t *testing.T, choose func(connection int) (server string)) string {
	t.Helper()
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close() })
	go func() {
		// A connection is known by the identifier its client chose first, and
		// then by the one the server gave it, which a second ClientHello
		// carries. Any later packet goes to the newest connection.
		var newest net.Conn
		var lock sync.Mutex // for known
		known, connections := map[string]net.Conn{}, 0
		defer func() {
			lock.Lock()
			defer lock.Unlock()
			for _, back := range known {
				back.Close()
			}
		}()
		buffer := make([]byte, 2048)
		for {
			n, client, err := front.ReadFrom(buffer)
			if err != nil {
				return
			}
			packet := buffer[:n]
			if isOpening(packet) {
				name := string(packet[6 : 6+int(packet[5])])
				lock.Lock()
				back := known[name]
				lock.Unlock()
				if back == nil {
					if back, err = net.Dial("udp", choose(connections)); err != nil {
						return
					}
					connections++
					newest = back
					lock.Lock()
					known[name] = back
					lock.Unlock()
					go func() {
						reply := make([]byte, 2048)
						for {
							n, err := back.Read(reply)
							if err != nil {
								return
							}
							// A long header: the client's identifier, then the server's.
							if at := 6 + int(reply[5]); reply[0]&0x80 != 0 && n > at && n > at+int(reply[at]) {
								lock.Lock()
								known[string(reply[at+1:at+1+int(reply[at])])] = back
								lock.Unlock()
							}
							_, _ = front.WriteTo(reply[:n], client)
						}
					}()
				}
				_, _ = back.Write(packet)
			} else if newest != nil {
				_, _ = newest.Write(packet)
			}
		}
	}()
	return front.LocalAddr().String()
}

func groupNames(report *tlsreport.Report) []string {
	names := []string{}
	for _, group := range report.KeyExchange.TLS13Groups {
		names = append(names, group.Name)
	}
	return names
}

// TestTurnedAwayIsNotNo: a server that turns a connection away has not said
// what it thinks of the group offered.
func TestTurnedAwayIsNotNo(t *testing.T) {
	good, refusing := startServer(t, []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.CurveP256}), turningAway(t)
	all := []string{"X25519MLKEM768", "SecP256r1MLKEM768", "secp256r1 (P-256)"}
	const firstGroup = 4 // after the opening offer and three services
	for _, c := range []struct {
		name    string
		away    []int
		groups  []string
		problem string // the start of the first
	}{
		{"never", nil, all, ""},
		{"at first", []int{0}, all, ""},
		{"once", []int{firstGroup}, all, ""},
		// The opening offer was answered with this one, which settles it.
		{"twice, the group in use", []int{firstGroup, firstGroup + 1}, all, ""},
		{"twice", []int{firstGroup + 1, firstGroup + 2}, []string{"X25519MLKEM768", "secp256r1 (P-256)"}, tlsreport.UnansweredPostQuantum + " (SecP256r1MLKEM768), so"},
		// The four groups before P-256 are refused or accepted at once.
		{"a classical group", []int{firstGroup + 4, firstGroup + 5}, []string{"X25519MLKEM768", "SecP256r1MLKEM768"}, "no answer to the offers of secp256r1 (P-256), so"},
		// The server has no such service, says Windows in this way.
		{"a service", []int{2, 3}, all, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			address := inFrontOf(t, func(n int) string {
				if slices.Contains(c.away, n) {
					return refusing
				}
				return good
			})
			scanner := &Scanner{Address: address, Host: "127.0.0.1", Timeout: 2 * time.Second}
			report := scanner.Scan()
			if got := groupNames(report); !slices.Equal(got, c.groups) {
				t.Errorf("groups %q, want %q; problems %q", got, c.groups, report.Problems)
			}
			if c.problem == "" {
				if len(report.Problems) != 0 || len(report.Incomplete) != 0 {
					t.Errorf("problems %q, incomplete %v", report.Problems, report.Incomplete)
				}
			} else if len(report.Problems) != 2 || !strings.HasPrefix(report.Problems[0], c.problem) ||
				!strings.Contains(report.Problems[1], "CONNECTION_REFUSED") || !slices.Equal(report.Incomplete, []string{coverage.NoAnswer}) {
				t.Errorf("problems %q, incomplete %v", report.Problems, report.Incomplete)
			}
			if !slices.Equal(scanner.Applications, []string{"h3"}) {
				t.Errorf("services %q", scanner.Applications)
			}
		})
	}

	// Always: it is there, but nothing is known about it.
	scanner := &Scanner{Address: refusing, Host: "127.0.0.1", Timeout: 2 * time.Second}
	report := scanner.Scan()
	if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "may be busy") || scanner.NoAnswer {
		t.Errorf("always turned away: problems %q, no answer %v", report.Problems, scanner.NoAnswer)
	}
}

// TestServicesInDoubt: a service the server says nothing about is not left
// out without a word, and one with a certificate of its own has it reported.
func TestServicesInDoubt(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	good := startServer(t, []tls.CurveID{tls.CurveP256})
	other := startServerWith(t, []tls.CurveID{tls.CurveP256}, func(c *tls.Config) { c.NextProtos = []string{"doq"} })
	address := inFrontOf(t, func(n int) string {
		switch n {
		case 2: // DNS over QUIC
			return other
		case 3, 4: // SMB, both times
			return silent.LocalAddr().String()
		}
		return good
	})
	scanner := &Scanner{Address: address, Host: "127.0.0.1", Timeout: 500 * time.Millisecond}
	report := scanner.Scan()
	if !slices.Equal(scanner.Applications, []string{"h3", "doq"}) {
		t.Errorf("services %q", scanner.Applications)
	}
	if len(report.Problems) != 1 || !strings.HasPrefix(report.Problems[0], "no answer when asked for smb,") || !slices.Equal(report.Incomplete, []string{coverage.NoAnswer}) {
		t.Errorf("problems %q, incomplete %v", report.Problems, report.Incomplete)
	}
	if len(report.Certificates) != 2 || !slices.Equal(report.Certificates[1].SeenDuring, []string{"QUIC handshake for doq"}) {
		t.Errorf("certificates %+v", report.Certificates)
	}
}

// TestLongTimeout: the QUIC package's own limit, 10 seconds unless it is told
// otherwise, never comes before the scan's. Its error looks like a refusal.
func TestLongTimeout(t *testing.T) {
	for _, timeout := range []time.Duration{time.Second, 10 * time.Second, time.Minute} {
		s := &Scanner{Timeout: timeout}
		if got := s.config(applications, groups).HandshakeTimeout; got <= timeout {
			t.Errorf("timeout %v: the package gives up after %v", timeout, got)
		}
	}
}
