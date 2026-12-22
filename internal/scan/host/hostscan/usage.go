package hostscan

// This file collects who uses a file: the programs, and the ports they
// listen on (inuse.go and names.go).

import (
	"sort"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// newUsage is a file nobody has been seen using yet.
func newUsage() *usage {
	return &usage{programs: map[string]bool{}, ports: map[int]bool{}, udp: map[int]bool{}, own: map[string]*usage{}}
}

// usage collects who uses one file.
type usage struct {
	programs map[string]bool
	ports    map[int]bool // TCP ports listened on
	udp      map[int]bool // UDP ports received on

	// own has the ports each program that listens listens on. It is part
	// of ports and udp, which are all of them together.
	own map[string]*usage
}

func (u *usage) add(program string, ports, udp []int) {
	u.programs[program] = true
	u.addPorts(ports, udp)
	if len(ports)+len(udp) == 0 {
		return
	}
	own := u.own[program]
	if own == nil {
		own = &usage{ports: map[int]bool{}, udp: map[int]bool{}}
		u.own[program] = own
	}
	own.addPorts(ports, udp)
}

// addPorts adds ports the programs together listen on, without saying which
// program. A result saved by an earlier version has only these.
func (u *usage) addPorts(ports, udp []int) {
	for _, port := range ports {
		u.ports[port] = true
	}
	for _, port := range udp {
		u.udp[port] = true
	}
}

func (u *usage) merge(other *usage) {
	for program := range other.programs {
		u.programs[program] = true
	}
	for port := range other.ports {
		u.ports[port] = true
	}
	for port := range other.udp {
		u.udp[port] = true
	}
	for program, own := range other.own {
		if u.own[program] == nil {
			u.own[program] = &usage{ports: map[int]bool{}, udp: map[int]bool{}}
		}
		u.own[program].merge(own)
	}
}

func sortedPorts(set map[int]bool) []int {
	ports := []int{}
	for port := range set {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	return ports
}

func sortedNames(set map[string]bool) []string {
	names := []string{}
	for name := range set {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Programs are the names of the programs using the file, in order.
func (u *usage) Programs() []string { return sortedNames(u.programs) }

// Ports and UDPPorts are what those programs listen on, in order.
func (u *usage) Ports() []int    { return sortedPorts(u.ports) }
func (u *usage) UDPPorts() []int { return sortedPorts(u.udp) }

// ByProgram is what each program that listens listens on, in the order of
// their names.
func (u *usage) ByProgram() []hostreport.ProgramPorts {
	listening := []hostreport.ProgramPorts{}
	for _, program := range sortedNames(u.programs) {
		if own := u.own[program]; own != nil {
			listening = append(listening, hostreport.ProgramPorts{Program: program, Ports: own.Ports(), UDPPorts: own.UDPPorts()})
		}
	}
	return listening
}
