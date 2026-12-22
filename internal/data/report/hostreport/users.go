package hostreport

// This file is who uses a readiness part: the programs, and what they listen
// on. The part has every name and port; the text here is for people.

import (
	"strconv"
	"strings"
)

const (
	maxNamed = 5 // how many programs UsedBy names before "and N more"

	// MaxPorts is how many ports of a kind UsedBy gives before "...".
	MaxPorts = 8
)

// SetUsers gives a part the programs that use its file.
func (p *PQPart) SetUsers(use FileUse) {
	p.Programs, p.Ports, p.UDPPorts, p.ProgramPorts = use.Programs, use.Ports, use.UDPPorts, use.ProgramPorts
}

// Listening says whether a program using the file accepts connections or
// packets from other machines, over TCP or UDP.
func (u FileUse) Listening() bool { return len(u.Ports) > 0 || len(u.UDPPorts) > 0 }

// UsedBy is the programs using a part and what they listen on, cut short
// where there are many: "nginx, postfix; listening on 25, 443". It is "" if
// none are known.
func (p PQPart) UsedBy() string {
	if ports := p.ListeningOn(); ports != "" {
		return p.UsedByPrograms() + "; listening on " + ports
	}
	return p.UsedByPrograms()
}

// UsedByPrograms is the first few programs: "curl, wget and 40 more".
func (p PQPart) UsedByPrograms() string {
	names := p.Programs
	if len(names) > maxNamed {
		names = append(names[:maxNamed:maxNamed], "and "+strconv.Itoa(len(names)-maxNamed)+" more")
	}
	return strings.Join(names, ", ")
}

// ListeningOn is the ports those programs listen on: "443",
// "UDP 500, 4500", or "443 and on UDP 443" for both kinds.
func (p PQPart) ListeningOn() string {
	where := []string{}
	if len(p.Ports) > 0 {
		where = append(where, portList(p.Ports))
	}
	if len(p.UDPPorts) > 0 {
		where = append(where, "UDP "+portList(p.UDPPorts))
	}
	return strings.Join(where, " and on ")
}

// portList is the ports as text, "25, 443", the first MaxPorts if there are
// more.
func portList(ports []int) string {
	list := []string{}
	for _, port := range ports[:min(len(ports), MaxPorts)] {
		list = append(list, strconv.Itoa(port))
	}
	if len(ports) > MaxPorts {
		list = append(list, "...")
	}
	return strings.Join(list, ", ")
}
