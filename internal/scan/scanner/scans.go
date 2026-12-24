package scanner

// This file says what scans each protocol, beside plain TLS and STARTTLS.
//
// A subject (package subject) judges and draws what is in a report. What fills that
// part of the report is a package under scan/protocols, so that a program that only
// judges saved results needs no scanner.

import (
	"github.com/clavesight/clavesight/internal/scan/protocol"
	"github.com/clavesight/clavesight/internal/scan/protocols/dtls"
	"github.com/clavesight/clavesight/internal/scan/protocols/ike"
	"github.com/clavesight/clavesight/internal/scan/protocols/openvpn"
	"github.com/clavesight/clavesight/internal/scan/protocols/oracle"
	"github.com/clavesight/clavesight/internal/scan/protocols/pptp"
	"github.com/clavesight/clavesight/internal/scan/protocols/quic"
	"github.com/clavesight/clavesight/internal/scan/protocols/ssh"
	"github.com/clavesight/clavesight/internal/scan/protocols/vnc"
	ikesubject "github.com/clavesight/clavesight/internal/subject/ike"
	oraclesubject "github.com/clavesight/clavesight/internal/subject/oracle"
	pptpsubject "github.com/clavesight/clavesight/internal/subject/pptp"
	sshsubject "github.com/clavesight/clavesight/internal/subject/ssh"
	vncsubject "github.com/clavesight/clavesight/internal/subject/vnc"
)

// carriers are the protocols whose scan fills in a TLS report. They have no part of
// the report of their own, so no subject either: the TLS subject judges and draws
// what they find.
var carriers = protocol.Carriers{
	openvpn.Carrier{},
	quic.Carrier{},
	dtls.Carrier{},
}

// scans are what scans for the subjects, by the name of their protocol. A test makes sure
// that each subject that can be scanned has one.
var scans = map[string]protocol.Scanning{
	vncsubject.Name:    vnc.Scanning{},
	sshsubject.Name:    ssh.Scanning{},
	ikesubject.Name:    ike.Scanning{},
	oraclesubject.Name: oracle.Scanning{},
	pptpsubject.Name:   pptp.Scanning{},
}
