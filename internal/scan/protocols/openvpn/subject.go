package openvpn

// This file makes OpenVPN a carrier (see package protocol): the usual TLS
// scan, with every connection made through OpenVPN's control channel
// (Connect). The report is a TLS one, so the TLS subject judges, summarises
// and draws it.

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocol"
	"github.com/clavesight/clavesight/internal/scan/protocols/tlsscan"
	"github.com/clavesight/clavesight/internal/util/connect"
)

// Name is the name given with --protocol.
const Name = "openvpn"

// port is OpenVPN's registered port.
const port = "1194"

// Carrier is OpenVPN as a carrier. It holds nothing.
type Carrier struct{}

var _ protocol.Carrier = Carrier{}

func (Carrier) Protocol() string                                { return Name }
func (Carrier) Service(string) (string, bool)                   { return "OpenVPN", false }
func (Carrier) FallbackPorts() []string                         { return nil }
func (Carrier) ProbePorts() []string                            { return []string{port} }
func (Carrier) Instead(*netreport.Server, protocol.Target) bool { return false }

// Scan tries UDP (OpenVPN's default) and then TCP on the same port, and
// scans whichever answers. target.Key is the *Key of a server that uses
// tls-auth, tls-crypt or tls-crypt-v2, or nil.
func (Carrier) Scan(report *netreport.Server, target protocol.Target) (bool, error) {
	key, _ := target.Key.(*Key)
	address := target.Address
	dialer := func(network string, protect *Protection, wait time.Duration) func() (net.Conn, error) {
		return func() (net.Conn, error) {
			conn, err := connect.Dial(target.Via, network, address, target.Timeout)
			if err != nil {
				return nil, err
			}
			control, err := Connect(conn, network == "tcp", wait, protect)
			if err != nil {
				conn.Close()
				return nil, err
			}
			return control, nil
		}
	}

	// Without a key there is one way to ask. With one, which of tls-crypt
	// and tls-auth (and its digest and direction) is found by trying each;
	// a wrong one gets no answer, so each is given only a short wait.
	protections := []*Protection{nil}
	wait := target.Timeout
	if key != nil {
		protections = nil
		for _, p := range Protections(key) {
			protections = append(protections, &p)
		}
		if len(protections) > 1 {
			wait = min(wait, 2*time.Second)
		}
	}

	network, failures := "", ""
	var protect *Protection
search:
	for _, candidate := range protections {
		failures = ""
		for _, over := range []string{"udp", "tcp"} {
			conn, err := dialer(over, candidate, wait)()
			if err != nil {
				failures += fmt.Sprintf("; over %s: %v", over, err)
				continue
			}
			conn.Close()
			network, protect = over, candidate
			break search
		}
	}
	if network == "" {
		if key != nil {
			return false, fmt.Errorf("no OpenVPN server at %s answered with this key, tried as %s%s", address, triedAs(protections), failures)
		}
		return false, fmt.Errorf("no OpenVPN server at %s%s", address, failures)
	}

	// What follows is an ordinary TLS report.
	report.Protocol = netreport.ProtocolTLS
	report.Target.Transport = network // "udp" or "tcp"
	report.Service = "OpenVPN over " + strings.ToUpper(network)
	if protect != nil {
		report.Service += " with " + protect.Name
	}
	report.Service += " (TLS control channel)"
	report.ProtocolDetection = "OpenVPN answered"
	if !target.Chosen {
		report.ProtocolDetection += " (tried because of the port number)"
	}
	s := &tlsscan.Scanner{Address: address, Host: target.Host, ServerName: target.ServerName,
		Timeout: target.Timeout, Dial: dialer(network, protect, target.Timeout)}
	report.TLS = s.Scan()
	return false, nil
}

// triedAs names the ways that a key was tried.
func triedAs(protections []*Protection) string {
	if len(protections) == 1 {
		return protections[0].Name
	}
	return "tls-crypt and tls-auth"
}
