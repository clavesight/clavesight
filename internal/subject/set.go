package subject

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

// Set is the subjects a part of clavesight works with. It is handed to the
// code that judges and draws reports (packages policy, estate, output and
// cbom), so that code does not depend on the subjects themselves, nor on the
// scanners inside them. Package list has the real one; a test can make its
// own, with made-up subjects.
//
// The order of each list is the order of the sections in a report.
type Set struct {
	Servers  []Server
	Carriers []Carrier
	Clients  []Client
	Finders  []Finder
	Hosts    []Host
}

// Standalone gives the subjects present in a report whose own Draw and
// AddToCBOM are called: all the present ones, except those another present
// subject draws inside its own sections (see Embedding).
func (set Set) Standalone(report *netreport.Server) []Server {
	embedded := map[string]bool{}
	for _, s := range set.Servers {
		if e, ok := s.(Embedding); ok && s.Present(report) {
			for _, name := range e.Embeds() {
				embedded[name] = true
			}
		}
	}
	var found []Server
	for _, s := range set.Servers {
		if s.Present(report) && !embedded[s.Name()] {
			found = append(found, s)
		}
	}
	return found
}

// Scannable gives the network subject that scans the protocol with this
// name (--protocol), or nil if there is none.
func (set Set) Scannable(protocol string) Scannable {
	for _, s := range set.Servers {
		if scannable, ok := s.(Scannable); ok && scannable.Protocol() == protocol {
			return scannable
		}
	}
	return nil
}

// ScannableOnPort gives the network subject whose usual port is this, or
// nil. A silent server on that port is taken to speak it.
func (set Set) ScannableOnPort(port string) Scannable {
	for _, s := range set.Servers {
		if scannable, ok := s.(Scannable); ok && slices.Contains(scannable.Ports(), port) {
			return scannable
		}
	}
	return nil
}

// ScannableOnUDPPort gives the network subject that runs over UDP on this
// port, or nil.
func (set Set) ScannableOnUDPPort(port string) Scannable {
	for _, s := range set.Servers {
		if scannable, ok := s.(Scannable); ok && slices.Contains(scannable.UDPPorts(), port) {
			return scannable
		}
	}
	return nil
}

// ScannableByGreeting gives the network subject whose server starts its
// first message with this greeting, or nil. A server of that protocol
// speaks first, so it is recognised without being asked anything.
func (set Set) ScannableByGreeting(greeting string) Scannable {
	for _, s := range set.Servers {
		if scannable, ok := s.(Scannable); ok && scannable.Greeting() != "" && strings.HasPrefix(greeting, scannable.Greeting()) {
			return scannable
		}
	}
	return nil
}

// Scannables are all the protocols the subjects can scan.
func (set Set) Scannables() []Scannable {
	var found []Scannable
	for _, s := range set.Servers {
		if scannable, ok := s.(Scannable); ok {
			found = append(found, scannable)
		}
	}
	return found
}

// Carrier gives the carrier that scans the protocol with this name
// (--protocol), or nil if there is none.
func (set Set) Carrier(protocol string) Carrier {
	for _, c := range set.Carriers {
		if c.Protocol() == protocol {
			return c
		}
	}
	return nil
}

// CarrierOnFallbackPort gives the carrier whose usual UDP port this is, or
// nil. In automatic mode a port that nothing answers on over TCP is taken
// to be that protocol.
func (set Set) CarrierOnFallbackPort(port string) Carrier {
	for _, c := range set.Carriers {
		if slices.Contains(c.FallbackPorts(), port) {
			return c
		}
	}
	return nil
}

// CarrierOnProbePort gives the carrier that is tried first on this port in
// automatic mode, or nil.
func (set Set) CarrierOnProbePort(port string) Carrier {
	for _, c := range set.Carriers {
		if slices.Contains(c.ProbePorts(), port) {
			return c
		}
	}
	return nil
}

// HarvestNowAnswers lists every answer about a machine that is about
// "harvest now, decrypt later", in the order of the subjects that declare
// them with HarvestNow (TLS, SSH, VPN). It is the one list the summary line,
// the overall answer, the fixes and the readiness report count from, so a
// protocol added by declaring HarvestNow appears in all of them.
func (set Set) HarvestNowAnswers() []MachineAnswer {
	answers := []MachineAnswer{}
	for _, host := range set.Hosts {
		if answer := host.ReadinessAnswer(); answer.Protocol != "" && answer.HarvestNow && !answer.Information {
			answers = append(answers, answer)
		}
	}
	return answers
}

// MachineAnswers lists the answers of their own that the host subjects give
// about a machine, in the order the reports show them: those that count in
// the machine's overall answer first, then the rest, each in the order of
// the list. Answers that are for information only are left out, and so are
// those the reports show on their own (FromStacks: TLS and SSH).
func (set Set) MachineAnswers() []MachineAnswer {
	counted, others := []MachineAnswer{}, []MachineAnswer{}
	for _, host := range set.Hosts {
		answer := host.ReadinessAnswer()
		switch {
		case answer.Protocol == "" || answer.Information || answer.FromStacks:
		case answer.HarvestNow:
			counted = append(counted, answer)
		default:
			others = append(others, answer)
		}
	}
	return append(counted, others...)
}

// ServerSummary gives the summary lines of a server's report: those of the
// first part of the report that has them, in the order the report is written
// (for SQL Server with both kinds of encryption, the usual one; for a
// followed redirect, the server scanned, not the one it points to). A web
// server's lines cover the QUIC (HTTP/3) service it advertised as well, if
// that was scanned. A report with no part is unknown.
//
// A scan's summary, the overview of a combined page and the readiness report
// all ask here, so they cannot disagree.
func (set Set) ServerSummary(report *netreport.Server) Summary {
	for _, s := range set.Servers {
		if s.Present(report) {
			return s.Summary(report)
		}
	}
	return judgement.UnknownSummary("")
}

// ClientSummary is ServerSummary for a client; a client that could not be
// read is unknown.
func (set Set) ClientSummary(report *netreport.Client) Summary {
	for _, s := range set.Clients {
		if s.Present(report) {
			return s.Summary(report)
		}
	}
	return judgement.UnknownSummary("")
}
