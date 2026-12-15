package scanner

// This file scans an OpenVPN server: the usual TLS scan, with every
// connection made through OpenVPN's control channel (protocols/openvpn).

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocols/openvpn"
	"github.com/clavesight/clavesight/internal/scan/protocols/tlsscan"
)

// openVPNPort is OpenVPN's registered port.
const openVPNPort = "1194"

// scanOpenVPN tries UDP (OpenVPN's default) and then TCP on the same port,
// and scans whichever answers.
func scanOpenVPN(report *netreport.Server, options Options, address string) error {
	dialer := func(network string, protect *openvpn.Protection, wait time.Duration) func() (net.Conn, error) {
		return func() (net.Conn, error) {
			conn, err := net.DialTimeout(network, address, options.Timeout)
			if err != nil {
				return nil, err
			}
			control, err := openvpn.Connect(conn, network == "tcp", wait, protect)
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
	protections := []*openvpn.Protection{nil}
	wait := options.Timeout
	if options.OpenVPNKey != nil {
		protections = nil
		for _, p := range openvpn.Protections(options.OpenVPNKey) {
			protections = append(protections, &p)
		}
		wait = min(wait, 2*time.Second)
	}

	network, failures := "", ""
	var protect *openvpn.Protection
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
		if options.OpenVPNKey != nil {
			return fmt.Errorf("no OpenVPN server at %s answered with this key, tried as tls-crypt and tls-auth%s", address, failures)
		}
		return fmt.Errorf("no OpenVPN server at %s%s", address, failures)
	}

	report.Protocol = ProtocolTLS
	report.Service = "OpenVPN over " + strings.ToUpper(network)
	if protect != nil {
		report.Service += " with " + protect.Name
	}
	report.Service += " (TLS control channel)"
	report.ProtocolDetection = "OpenVPN answered"
	if options.Protocol != ProtocolOpenVPN {
		report.ProtocolDetection += " (tried because of the port number)"
	}
	s := &tlsscan.Scanner{Address: address, Host: options.Host, ServerName: options.ServerName,
		Timeout: options.Timeout, Dial: dialer(network, protect, options.Timeout)}
	report.TLS = s.Scan()
	return nil
}
