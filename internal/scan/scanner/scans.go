package scanner

// This file says what scans each protocol, beside plain TLS and STARTTLS.
//
// A subject (package subject) judges and draws what is in a report. What fills that
// part of the report is a package under scan/protocols, so that a program that only
// judges saved results needs no scanner.

import (
	"github.com/clavesight/clavesight/internal/scan/protocols/carrier"
	"github.com/clavesight/clavesight/internal/scan/protocols/dtls"
	"github.com/clavesight/clavesight/internal/scan/protocols/openvpn"
	"github.com/clavesight/clavesight/internal/scan/protocols/quic"
	"github.com/clavesight/clavesight/internal/scan/protocols/vnc"
	"github.com/clavesight/clavesight/internal/subject"
	vncsubject "github.com/clavesight/clavesight/internal/subject/vnc"
)

// carriers are the protocols whose scan fills in a TLS report. They have no part of
// the report of their own, so no subject either: the TLS subject judges and draws
// what they find.
var carriers = carrier.Set{
	openvpn.Carrier{},
	quic.Carrier{},
	dtls.Carrier{},
}

// scans are what scans for the subjects that do not do it themselves, by the name of
// their protocol.
var scans = map[string]subject.Scanning{
	vncsubject.Name: vnc.Scanning{},
}

// scanningOf gives what scans a protocol: its own package or, for one not in the
// table, the subject. It is nil if neither does, which a test makes sure of.
func scanningOf(protocol subject.Scannable) subject.Scanning {
	if scanning, found := scans[protocol.Protocol()]; found {
		return scanning
	}
	scanning, _ := protocol.(subject.Scanning)
	return scanning
}
