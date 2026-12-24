package quic

// This file makes QUIC a carrier (see package carrier): it says how QUIC is
// found with --protocol and scanned. The scan itself is in scan.go. QUIC has
// no part of the report of its own, because the report it gives is a TLS
// one: the TLS subject judges, summarises and draws it.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/protocols/carrier"
	"github.com/clavesight/clavesight/internal/subject"
)

// Carrier is QUIC as a carrier. It holds nothing.
type Carrier struct{}

var _ carrier.Carrier = Carrier{}

// Protocol is the name given with --protocol, which the report keeps.
func (Carrier) Protocol() string { return netreport.ProtocolQUIC }

// Service is a general name: Scan replaces it with what actually answered.
func (Carrier) Service(string) (string, bool) { return "QUIC", false }

// FallbackPorts: QUIC is never assumed from a port; nmap-to-list writes
// "protocol=quic" for UDP 443, and a web server's advert names it.
func (Carrier) FallbackPorts() []string { return nil }

// ProbePorts: none.
func (Carrier) ProbePorts() []string { return nil }

// Instead: QUIC is not tried after another protocol went unanswered.
func (Carrier) Instead(*netreport.Server, subject.ScanTarget) bool { return false }

// labels name the protocols a server can speak inside QUIC.
var labels = map[string]string{
	"h3":  "QUIC (HTTP/3)",
	"doq": "DNS over QUIC",
	"smb": "SMB over QUIC (Windows file sharing)",
}

// Scan scans the QUIC server and says, in the report's service name, what
// actually answered rather than guessing from the port.
func (Carrier) Scan(report *netreport.Server, target subject.ScanTarget) (noAnswer bool, err error) {
	s := &Scanner{Address: target.Address, Via: target.Via, Host: target.Host, ServerName: target.ServerName, Timeout: target.Timeout}
	report.TLS = s.Scan()
	names := []string{}
	for _, application := range s.Applications {
		names = append(names, labels[application])
	}
	if len(names) > 0 {
		report.Service = strings.Join(names, " and ")
	}
	return s.NoAnswer, nil
}
