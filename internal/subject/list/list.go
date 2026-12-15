// Package list is the list of subjects: the one place that names them. The
// shared packages (policy, output, cbom, estate, scanner, hostscan) loop
// over what it gives and name no subject, so adding a check is a new
// package under internal/subject and one line here.
//
// The order is the order of the sections in a report.
package list

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/certfiles"
	"github.com/clavesight/clavesight/internal/subject/cryptopolicy"
	"github.com/clavesight/clavesight/internal/subject/disk"
	"github.com/clavesight/clavesight/internal/subject/dotnet"
	"github.com/clavesight/clavesight/internal/subject/dotnetprog"
	"github.com/clavesight/clavesight/internal/subject/dtls"
	"github.com/clavesight/clavesight/internal/subject/goprog"
	"github.com/clavesight/clavesight/internal/subject/ike"
	"github.com/clavesight/clavesight/internal/subject/installed"
	"github.com/clavesight/clavesight/internal/subject/java"
	"github.com/clavesight/clavesight/internal/subject/libraries"
	"github.com/clavesight/clavesight/internal/subject/machinecerts"
	"github.com/clavesight/clavesight/internal/subject/mssql"
	"github.com/clavesight/clavesight/internal/subject/openssh"
	"github.com/clavesight/clavesight/internal/subject/openvpn"
	"github.com/clavesight/clavesight/internal/subject/oracle"
	"github.com/clavesight/clavesight/internal/subject/pptp"
	"github.com/clavesight/clavesight/internal/subject/quic"
	"github.com/clavesight/clavesight/internal/subject/schannel"
	"github.com/clavesight/clavesight/internal/subject/signingkeys"
	"github.com/clavesight/clavesight/internal/subject/ssh"
	"github.com/clavesight/clavesight/internal/subject/tls"
	"github.com/clavesight/clavesight/internal/subject/truststore"
	"github.com/clavesight/clavesight/internal/subject/vnc"
	"github.com/clavesight/clavesight/internal/subject/vpn"
	"github.com/clavesight/clavesight/internal/subject/wincrypto"
	"github.com/clavesight/clavesight/internal/subject/winhttp"
)

// VNC and SQL Server come before TLS: they have a TLS report as well, and
// the first subject that is present gives the summary lines, so they (which
// cover the TLS report in them) must come first.
var servers = []subject.Server{
	vnc.Subject{},
	mssql.Subject{},
	tls.Subject{},
	ssh.Subject{},
	ike.Subject{},
	oracle.Subject{},
	pptp.Subject{},
}

// carriers are the protocols whose scan fills a TLS report: they have no
// part of the report of their own, so they are not in servers.
var carriers = []subject.Carrier{
	openvpn.Carrier{},
	quic.Carrier{},
	dtls.Carrier{},
}

// clients are the protocols that are subjects in listening mode, in report
// order. A subject has a Server and a Client when it has both sides.
var clients = []subject.Client{
	tls.ClientSubject{},
	ssh.ClientSubject{},
	ike.ClientSubject{},
}

// finders are the kinds of thing the disk search finds, in the order a file
// is offered to them and their items are listed.
var finders = []subject.Finder{
	libraries.Finder{},        // first: the libraries came before everything else the search finds
	java.InstallationFinder{}, // right after the libraries: the readiness parts keep this order
	java.LibraryFinder{},      // before dotnet and Go: the readiness parts keep this order
	dotnetprog.Finder{},       // before goprog: the readiness parts keep this order
	goprog.Finder{},
}

var hosts = []subject.Host{
	installed.Subject{},
	signingkeys.Subject{},
	truststore.Subject{},
	disk.Subject{},
	cryptopolicy.Subject{},
	openssh.Server{},
	openssh.Client{},
	vpn.Subject{},
	schannel.Subject{},
	dotnet.Subject{},
	winhttp.Subject{},
	wincrypto.Subject{},
	// The machine's certificates come last: their readiness parts always
	// followed every other subject's.
	machinecerts.Subject{},
	certfiles.Subject{}, // after the machine's certificates, which it leaves out
}

// Servers are the network protocols that are subjects, in report order.
func Servers() []subject.Server { return servers }

// Standalone gives the subjects present in a report whose own Draw and
// AddToCBOM are called: all the present ones, except those another present
// subject draws inside its own sections (see subject.Embedding).
func Standalone(report *netreport.Server) []subject.Server {
	embedded := map[string]bool{}
	for _, s := range servers {
		if e, ok := s.(subject.Embedding); ok && s.Present(report) {
			for _, name := range e.Embeds() {
				embedded[name] = true
			}
		}
	}
	var found []subject.Server
	for _, s := range servers {
		if s.Present(report) && !embedded[s.Name()] {
			found = append(found, s)
		}
	}
	return found
}

// Clients are the protocols that are subjects in listening mode, in report
// order.
func Clients() []subject.Client { return clients }

// Finders are the kinds of thing the disk search finds, in the order a file
// is offered to them.
func Finders() []subject.Finder { return finders }

// Hosts are the host report's sections that are subjects, in report order.
func Hosts() []subject.Host { return hosts }

// Scannable gives the network subject that scans the protocol with this
// name (-protocol), or nil if there is none.
func Scannable(protocol string) subject.Scannable {
	for _, s := range servers {
		if scannable, ok := s.(subject.Scannable); ok && scannable.Protocol() == protocol {
			return scannable
		}
	}
	return nil
}

// ScannableOnPort gives the network subject whose usual port is this, or
// nil. A silent server on that port is taken to speak it.
func ScannableOnPort(port string) subject.Scannable {
	for _, s := range servers {
		if scannable, ok := s.(subject.Scannable); ok && slices.Contains(scannable.Ports(), port) {
			return scannable
		}
	}
	return nil
}

// ScannableOnUDPPort gives the network subject that runs over UDP on this
// port, or nil.
func ScannableOnUDPPort(port string) subject.Scannable {
	for _, s := range servers {
		if scannable, ok := s.(subject.Scannable); ok && slices.Contains(scannable.UDPPorts(), port) {
			return scannable
		}
	}
	return nil
}

// ScannableByGreeting gives the network subject whose server starts its
// first message with this greeting, or nil. A server of that protocol
// speaks first, so it is recognised without being asked anything.
func ScannableByGreeting(greeting string) subject.Scannable {
	for _, s := range servers {
		if scannable, ok := s.(subject.Scannable); ok && scannable.Greeting() != "" && strings.HasPrefix(greeting, scannable.Greeting()) {
			return scannable
		}
	}
	return nil
}

// Scannables are all the protocols the subjects can scan.
func Scannables() []subject.Scannable {
	var found []subject.Scannable
	for _, s := range servers {
		if scannable, ok := s.(subject.Scannable); ok {
			found = append(found, scannable)
		}
	}
	return found
}

// Carriers are the protocols whose scan result is a TLS report.
func Carriers() []subject.Carrier { return carriers }

// Carrier gives the carrier that scans the protocol with this name
// (-protocol), or nil if there is none.
func Carrier(protocol string) subject.Carrier {
	for _, c := range carriers {
		if c.Protocol() == protocol {
			return c
		}
	}
	return nil
}

// CarrierOnFallbackPort gives the carrier whose usual UDP port this is, or
// nil. In automatic mode a port that nothing answers on over TCP is taken
// to be that protocol.
func CarrierOnFallbackPort(port string) subject.Carrier {
	for _, c := range carriers {
		if slices.Contains(c.FallbackPorts(), port) {
			return c
		}
	}
	return nil
}

// CarrierOnProbePort gives the carrier that is tried first on this port in
// automatic mode, or nil.
func CarrierOnProbePort(port string) subject.Carrier {
	for _, c := range carriers {
		if slices.Contains(c.ProbePorts(), port) {
			return c
		}
	}
	return nil
}
