// Package vnc scans a VNC (remote desktop) server.
//
// VNC speaks the "RFB" protocol (RFC 6143). The server greets with its
// version, the client answers with one, and the server then lists the
// "security types" it accepts. All of that, and a little more for some
// types, happens before any login:
//
//   - VeNCrypt lists "subtypes", several of which switch to TLS;
//   - the RSA-AES types send the server's RSA public key;
//   - Apple's type sends the size of its Diffie-Hellman group.
//
// We never send a user name or password.
//
// # FEW CONNECTIONS
//
// TigerVNC (and others) block an address after 5 connections that do not log
// in. So a full TLS scan is impossible: where TLS with a certificate is
// offered, one handshake is made, on the same connection that listed the
// types. It shows only what the server chose, so a second one is made where
// that leaves the answer open (see secondHandshake). A scan makes at most three
// connections: these two, and one to read the RSA key or the group's size.
package vnc

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
	"github.com/clavesight/clavesight/internal/scan/protocol"
	"github.com/clavesight/clavesight/internal/scan/protocols/tlsscan"
	"github.com/clavesight/clavesight/internal/util/connect"
	"github.com/clavesight/clavesight/internal/util/hostname"
)

// Scanner holds the settings for scanning one VNC server.
type Scanner struct {
	Address string        // "ip:port"
	Timeout time.Duration // for each connection

	// Via is how the connections are opened (package connect): nil for the
	// ordinary way, from this machine's own network.
	Via connect.Way

	// Host and ServerName are for the certificate (see tlsscan.Scanner).
	Host       string
	ServerName string
}

// Scanning scans a VNC server for the subject (package subject/vnc), which judges
// and draws what is found. It holds nothing.
type Scanning struct{}

var _ protocol.Scanning = Scanning{}

// Scan fills in the VNC part of the report, and the TLS part if there was a
// handshake.
func (Scanning) Scan(report *netreport.Server, target protocol.Target) {
	s := &Scanner{Address: target.Address, Via: target.Via, Host: target.Host, ServerName: target.ServerName, Timeout: target.Timeout}
	report.VNC, report.TLS = s.Scan()
}

// maxList limits how much of a server's own text we read.
const maxList = 4096

// refused is the error when the server turns us away with a reason.
func refused(reason string) error {
	return errors.New("the VNC server refused the connection: " + reason)
}

// open connects and exchanges versions. It returns the security types the
// server lists, and the server's version.
func (s *Scanner) open(conn net.Conn) (types []byte, version string, err error) {
	greeting := make([]byte, 12) // "RFB 003.008\n"
	if _, err := io.ReadFull(conn, greeting); err != nil {
		return nil, "", fmt.Errorf("no VNC greeting: %w", err)
	}
	var major, minor int
	if _, err := fmt.Sscanf(string(greeting), "RFB %03d.%03d\n", &major, &minor); err != nil {
		return nil, "", errors.New("the greeting is not from a VNC server")
	}
	version = fmt.Sprintf("%d.%d", major, minor)

	// Answer with the newest version we know that the server has.
	ours := "RFB 003.008\n"
	old := major == 3 && minor < 7
	if old {
		ours = "RFB 003.003\n"
	} else if major == 3 && minor == 7 {
		ours = "RFB 003.007\n"
	}
	if _, err := io.WriteString(conn, ours); err != nil {
		return nil, version, err
	}

	if old { // version 3.3: the server decides, and sends one number
		number, err := readUint32(conn)
		if err != nil {
			return nil, version, err
		}
		if number == 0 {
			return nil, version, refused(readReason(conn))
		}
		return []byte{byte(number)}, version, nil
	}
	count, err := readBytes(conn, 1)
	if err != nil {
		return nil, version, err
	}
	if count[0] == 0 { // refused, with a reason
		return nil, version, refused(readReason(conn))
	}
	types, err = readBytes(conn, int(count[0]))
	return types, version, err
}

// choose connects and picks one security type.
func (s *Scanner) choose(securityType byte) (net.Conn, error) {
	conn, err := connect.Dial(s.Via, "tcp", s.Address, s.Timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(s.Timeout))
	types, version, err := s.open(conn)
	if err == nil && !slices.Contains(types, securityType) {
		err = errors.New("the security type is no longer offered")
	}
	if err == nil && version != "3.3" {
		_, err = conn.Write([]byte{securityType})
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// veNCryptSubtypes carries out VeNCrypt's own version exchange, after the
// type has been chosen, and returns the subtypes offered.
func veNCryptSubtypes(conn net.Conn) ([]uint32, error) {
	if _, err := readBytes(conn, 2); err != nil { // server's VeNCrypt version
		return nil, err
	}
	if _, err := conn.Write([]byte{0, 2}); err != nil { // we use 0.2
		return nil, err
	}
	ack, err := readBytes(conn, 1)
	if err != nil {
		return nil, err
	}
	if ack[0] != 0 {
		return nil, errors.New("the server does not speak VeNCrypt 0.2")
	}
	count, err := readBytes(conn, 1)
	if err != nil {
		return nil, err
	}
	subtypes := []uint32{}
	for range int(count[0]) {
		subtype, err := readUint32(conn)
		if err != nil {
			return nil, err
		}
		subtypes = append(subtypes, subtype)
	}
	return subtypes, nil
}

// Scan lists the server's security types. The second result describes the
// one TLS handshake made, or is nil if there was none.
func (s *Scanner) Scan() (*vncreport.Report, *tlsreport.Report) {
	if s.Timeout == 0 {
		s.Timeout = 5 * time.Second
	}
	report := &vncreport.Report{SecurityTypes: []vncreport.TypeReport{}, Notes: []string{}, Problems: []string{}}
	problem := func(text string) {
		report.Incomplete = coverage.Add(report.Incomplete, coverage.NotTested)
		report.Problems = append(report.Problems, text)
	}

	conn, err := connect.Dial(s.Via, "tcp", s.Address, s.Timeout)
	if err != nil {
		problem(err.Error())
		return report, nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.Timeout))
	types, version, err := s.open(conn)
	report.ProtocolVersion = version
	if err != nil {
		problem(err.Error())
		return report, nil
	}
	names := []string{}
	for _, number := range types {
		names = append(names, vncreport.DescribeType(number).Name)
	}
	report.Offered = strings.Join(names, ", ")

	// VeNCrypt is only a wrapper: list what is inside it, and make the TLS
	// handshake, on this first connection.
	var throughTLS *tlsreport.Report
	var usedSubtype uint32
	if slices.Contains(types, vncreport.TypeVeNCrypt) && version != "3.3" {
		subtypes := []uint32{}
		if _, err = conn.Write([]byte{vncreport.TypeVeNCrypt}); err == nil {
			subtypes, err = veNCryptSubtypes(conn)
		}
		if err != nil {
			problem(vncreport.SubtypesProblem + ": " + err.Error())
		}
		for _, subtype := range subtypes {
			// The list may repeat ordinary types, which have small numbers.
			if subtype < 256 {
				if !slices.Contains(types, byte(subtype)) {
					types = append(types, byte(subtype))
				}
				continue
			}
			report.SecurityTypes = append(report.SecurityTypes, vncreport.DescribeSubtype(subtype))
		}
		for _, wanted := range vncreport.CertificateSubtypes {
			if slices.Contains(subtypes, wanted) {
				usedSubtype = wanted
				if throughTLS, err = s.handshake(conn, wanted); err != nil {
					problem("the TLS handshake inside VeNCrypt failed: " + err.Error())
				}
				break
			}
		}
	}
	conn.Close()

	// All the RSA-AES types use the same key: ask once, even if that fails, as
	// servers block an address that keeps connecting.
	rsaBits, askedRSA := 0, false
	for _, number := range types {
		if number == vncreport.TypeVeNCrypt {
			continue
		}
		entry := vncreport.DescribeType(number)
		switch number {
		case vncreport.TypeRSAAES, vncreport.TypeRSAAESne, vncreport.TypeRSAAES256, vncreport.TypeRSAAES256ne:
			// The server sends its key: the size in bits, then the key.
			if !askedRSA {
				askedRSA = true
				bits, err := s.readNumber(number, readUint32)
				if err != nil {
					problem("could not read the " + entry.Name + " key: " + err.Error())
				}
				rsaBits = int(bits)
			}
			entry = withKeySize(entry, rsaBits, certinfo.KeyPrimitives("RSA", rsaBits, ""))
		case vncreport.TypeApple:
			// A generator, then the length of the prime in bytes.
			if length, err := s.readNumber(number, readAppleLength); err != nil {
				problem("could not read the " + entry.Name + " group: " + err.Error())
			} else {
				bits := int(length) * 8
				entry = withKeySize(entry, bits, []string{tlsreport.FFDHPrimitive(bits)})
			}
		}
		report.SecurityTypes = append(report.SecurityTypes, entry)
	}

	if throughTLS != nil {
		report.Notes = append(report.Notes, "The TLS results come from "+s.secondHandshake(report, throughTLS, usedSubtype)+", so they show only what the server chose: VNC servers block repeated connections, so TLS is not scanned in full.")
	}
	return report, throughTLS
}

// handshake picks a VeNCrypt subtype with a certificate and makes one TLS
// handshake, offering everything.
func (s *Scanner) handshake(conn net.Conn, subtype uint32) (*tlsreport.Report, error) {
	if err := pickSubtype(conn, subtype); err != nil {
		return nil, err
	}
	return s.startTLS(conn, tls.VersionTLS10, nil)
}

// pickSubtype chooses a VeNCrypt subtype. TLS starts once it is accepted.
func pickSubtype(conn net.Conn, subtype uint32) error {
	if _, err := conn.Write(binary.BigEndian.AppendUint32(nil, subtype)); err != nil {
		return err
	}
	ack, err := readBytes(conn, 1)
	if err != nil {
		return err
	}
	if ack[0] != 1 {
		return errors.New("the server refused the subtype")
	}
	return nil
}

// startTLS makes a TLS handshake offering the versions from oldest on, and the
// given groups (nil for Go's own list, which has ML-KEM first).
func (s *Scanner) startTLS(conn net.Conn, oldest uint16, groups []tls.CurveID) (*tlsreport.Report, error) {
	name := s.ServerName
	if name == "" {
		name = s.Host
	}
	name = hostname.ToAskFor(name)
	client := tls.Client(conn, &tls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: oldest,
		CipherSuites: tlsscan.EveryGoCipherSuite(), CurvePreferences: groups})
	if err := client.Handshake(); err != nil {
		return nil, err
	}
	return tlsscan.OneHandshakeReport(client.ConnectionState(), name, name), nil
}

// The two kinds of group, for a second handshake that offers one kind only.
var (
	classicalGroups   = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	postQuantumGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
)

// secondHandshake asks what the first one left open, and adds the answer to
// its report. The first offered both kinds of key exchange, so one that chose
//
//   - a post-quantum group does not say whether the server takes classical key
//     exchange too, which is offered alone now;
//   - a classical group in TLS 1.3 does not say whether the server has ML-KEM
//     as well and prefers the other, so ML-KEM is offered alone.
//
// None is needed after TLS 1.2 or older, which has no ML-KEM, nor when the
// server has another way in, which is a classical fallback already. The result
// says, for the report's note, how many handshakes there were.
func (s *Scanner) secondHandshake(report *vncreport.Report, first *tlsreport.Report, subtype uint32) string {
	const single = "a single handshake"
	groups := first.KeyExchange.TLS13Groups
	if len(groups) == 0 {
		return single
	}
	kind, oldest, offer, doubt := "classical", uint16(tls.VersionTLS10), classicalGroups, tlsreport.UnansweredTLS12+", nor to classical key exchange alone"
	postQuantum := groups[0].IsPostQuantum()
	if !postQuantum {
		kind, oldest, offer, doubt = "post-quantum", tls.VersionTLS13, postQuantumGroups, tlsreport.UnansweredPostQuantum
	} else if len(vncreport.OtherWays(report.SecurityTypes)) > 0 {
		return single
	}
	second, turnedDown, err := s.offerOnly(subtype, oldest, offer)
	switch {
	case turnedDown:
		// Now it is known: the server takes only what it chose.
		return single + " (a second, offering only " + kind + " key exchange, was refused)"
	case err != nil:
		first.Problems = append(first.Problems, doubt+" ("+err.Error()+")")
		report.Incomplete = coverage.Add(report.Incomplete, coverage.NoAnswer)
		return single
	}
	addHandshake(first, second)
	// Offered both, with ML-KEM first, the server chose the first in the list.
	// If that is classical, it went by an order of its own.
	first.KeyExchange.TLS13GroupsPreference = tlsreport.PreferenceServer
	if postQuantum {
		first.KeyExchange.TLS13GroupsPreference = tlsreport.PreferenceUnknownFirst
	}
	return "two handshakes"
}

// offerOnly connects again and makes a handshake with the given groups only.
// turnedDown says that the server got as far as reading the offer, and ended
// the connection: a refusal, not silence.
func (s *Scanner) offerOnly(subtype uint32, oldest uint16, groups []tls.CurveID) (answer *tlsreport.Report, turnedDown bool, err error) {
	conn, err := s.choose(vncreport.TypeVeNCrypt)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	if _, err := veNCryptSubtypes(conn); err != nil {
		return nil, false, err
	}
	if err := pickSubtype(conn, subtype); err != nil {
		return nil, false, err
	}
	answer, err = s.startTLS(conn, oldest, groups)
	return answer, err != nil && tlsscan.HungUp(err), err
}

// addHandshake adds what a second handshake showed to the report of the first.
func addHandshake(first, second *tlsreport.Report) {
	if version := second.ProtocolVersions[0]; version.Version != first.ProtocolVersions[0].Version {
		// The first was TLS 1.3, and versions run from oldest to newest.
		first.ProtocolVersions = append([]tlsreport.VersionReport{version}, first.ProtocolVersions...)
		first.CipherSuites = append(first.CipherSuites, second.CipherSuites...)
	} else if len(second.CipherSuites) > 0 && len(first.CipherSuites) > 0 {
		for _, suite := range second.CipherSuites[0].Suites {
			if !slices.ContainsFunc(first.CipherSuites[0].Suites, func(s tlsreport.CipherSuiteReport) bool { return s.ID == suite.ID }) {
				first.CipherSuites[0].Suites = append(first.CipherSuites[0].Suites, suite)
			}
		}
	}
	first.KeyExchange.TLS13Groups = append(first.KeyExchange.TLS13Groups, second.KeyExchange.TLS13Groups...)
	first.KeyExchange.LegacyECDHECurves = append(first.KeyExchange.LegacyECDHECurves, second.KeyExchange.LegacyECDHECurves...)
	for _, certificate := range second.Certificates {
		if !slices.ContainsFunc(first.Certificates, func(c tlsreport.CertificateReport) bool {
			return c.SHA256Fingerprint == certificate.SHA256Fingerprint
		}) {
			first.Certificates = append(first.Certificates, certificate)
		}
	}
}

// readNumber chooses a security type and reads the number the server then
// sends about its key.
func (s *Scanner) readNumber(securityType byte, read func(io.Reader) (uint32, error)) (uint32, error) {
	conn, err := s.choose(securityType)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	return read(conn)
}

func readAppleLength(r io.Reader) (uint32, error) {
	data, err := readBytes(r, 4) // 2 bytes generator, 2 bytes length
	if err != nil {
		return 0, err
	}
	return uint32(binary.BigEndian.Uint16(data[2:])), nil
}

func readBytes(r io.Reader, n int) ([]byte, error) {
	data := make([]byte, n)
	_, err := io.ReadFull(r, data)
	return data, err
}

func readUint32(r io.Reader) (uint32, error) {
	data, err := readBytes(r, 4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(data), nil
}

// readReason reads the text a server sends when it refuses a connection.
func readReason(r io.Reader) string {
	length, err := readUint32(r)
	if err != nil {
		return "no reason given"
	}
	text, err := readBytes(r, int(min(length, maxList)))
	if err != nil {
		return "no reason given"
	}
	return string(text)
}

// withKeySize records the size of the key or group a security type uses,
// where the server revealed it: the number of bits, and the building block
// for that size, which the policy judges along with the type's own. A size
// that could not be read (0) changes nothing.
func withKeySize(entry vncreport.TypeReport, bits int, size []string) vncreport.TypeReport {
	if bits == 0 {
		return entry
	}
	entry.KeyBits = scalar.Bits(bits)
	// A new list: the type's own is shared with the registry's table.
	entry.Primitives = append(slices.Clone(entry.Primitives), size...)
	return entry
}
