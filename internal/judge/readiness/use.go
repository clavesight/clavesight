package readiness

// This file marks which parts of the readiness summary are in use, from
// what the scan recorded in the report (package hostscan, inuse.go, which
// explains what each mark means).

import (
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// containerStorage are the folders holding container images. A file there
// can be in use inside a container, which is not looked into.
var containerStorage = []string{"/var/lib/docker/", "/var/lib/containers/", "/var/lib/containerd/",
	"/var/lib/lxc/", "/var/lib/lxd/", "/var/snap/", `\programdata\docker\`,
	"/var/lib/incus/", "/run/clavesight-mount-", "/.local/share/containers/", "/var/lib/rancher/", "/.local/share/docker/"}

// ApplyUse sets each part's Use and the programs using it, and returns the parts with one
// added for each old library copy still running. Where the programs were
// not read, nothing is marked.
func ApplyUse(subjects subject.Set, report *hostreport.Report, parts []subject.StackPart) []hostreport.PQPart {
	if report.Running == nil {
		return reportParts(parts)
	}
	users := map[string]hostreport.FileUse{}
	if report.ReadinessFacts != nil {
		for _, file := range report.ReadinessFacts.Files {
			users[file.Path] = file
		}
	}
	for i := range parts {
		part := &parts[i]
		if part.File == "" {
			continue
		}
		total, used := users[part.File]
		switch {
		case used && total.Listening():
			part.Use = hostreport.UseListening
			part.SetUsers(total)
		case used:
			part.Use = hostreport.UseRunning
			part.SetUsers(total)
		case len(linkedBy(report, part.File)) > 0:
			part.Use = hostreport.UseLinked
			part.Programs = namesOf(linkedBy(report, part.File))
		default:
			lower := strings.ToLower(part.File)
			if !slices.ContainsFunc(containerStorage, func(folder string) bool { return strings.Contains(lower, folder) }) {
				part.Use = hostreport.UseNotSeen
			}
		}
	}
	return append(reportParts(parts), replacedParts(subjects, report.Running.Replaced)...)
}

// replacedParts are the parts for old copies of TLS and SSH libraries
// still running: each is a part of its own.
func replacedParts(subjects subject.Set, replaced []hostreport.ReplacedLibrary) []hostreport.PQPart {
	old := []hostreport.PQPart{}
	for _, was := range replaced {
		for _, finder := range subjects.Finders {
			replacing, ok := finder.(subject.Replacing)
			if !ok {
				continue
			}
			name, protocol, known := replacing.ReplacedStack(filepath.Base(was.Path))
			if !known {
				continue
			}
			part := hostreport.PQPart{Protocol: protocol, What: "old copy of " + name + " still running", Path: was.Path,
				PostQuantum: hostreport.ReadyUnknown, Why: "replaced on disk, and the running copy could not be read, so not checked: restart the programs using it",
				Use: hostreport.UseRunning, Name: name}
			use := hostreport.FileUse{Programs: was.Programs, Ports: was.Ports, UDPPorts: was.UDPPorts, ProgramPorts: was.ProgramPorts}
			part.SetUsers(use)
			if was.Name != "" && (was.Version != "" || catalogue.ByFile(was.Name)) {
				part.Name, part.Version = was.Name, was.Version
				part.What = "old " + hostreport.VersionText(was.Name, was.Version) + " still running"
				if slices.Contains(was.Capabilities, catalogue.MLKEM) {
					part.Ready("the running copy (read from the programs' memory) supports ML-KEM, but its file was replaced: restart the programs using it")
				} else {
					// The fix is a restart, with nothing to install.
					part.NotReadyBySettings("the running copy (read from the programs' memory) has no ML-KEM, and its file was replaced: restart the programs using it so they use the one on disk")
				}
			}
			if use.Listening() {
				part.Use = hostreport.UseListening
			}
			old = append(old, part)
		}
	}
	return old
}

// linkedBy gives the programs and modules on the disk that need a
// library file: its LinkedBy, filled in by the disk search
// (disksearch.go). Other parts (programs, folders) give nothing.
func linkedBy(report *hostreport.Report, path string) []string {
	for _, library := range report.Libraries {
		if library.Path == path {
			return library.LinkedBy
		}
	}
	return nil
}

// namesOf is the names of the programs in these files, in order.
func namesOf(paths []string) []string {
	names := map[string]bool{}
	for _, path := range paths {
		names[filepath.Base(path)] = true
	}
	return sortedNames(names)
}

// NewUsage is a file nobody has been seen using yet.
func NewUsage() *Usage {
	return &Usage{programs: map[string]bool{}, ports: map[int]bool{}, udp: map[int]bool{}, own: map[string]*Usage{}}
}

// Usage collects who uses one file.
type Usage struct {
	programs map[string]bool
	ports    map[int]bool // TCP ports listened on
	udp      map[int]bool // UDP ports received on

	// own has the ports each program that listens listens on. It is part
	// of ports and udp, which are all of them together.
	own map[string]*Usage
}

func (u *Usage) Add(program string, ports, udp []int) {
	u.programs[program] = true
	u.AddPorts(ports, udp)
	if len(ports)+len(udp) == 0 {
		return
	}
	own := u.own[program]
	if own == nil {
		own = &Usage{ports: map[int]bool{}, udp: map[int]bool{}}
		u.own[program] = own
	}
	own.AddPorts(ports, udp)
}

// AddPorts adds ports the programs together listen on, without saying which
// program. A result saved by an earlier version has only these.
func (u *Usage) AddPorts(ports, udp []int) {
	for _, port := range ports {
		u.ports[port] = true
	}
	for _, port := range udp {
		u.udp[port] = true
	}
}

func (u *Usage) Merge(other *Usage) {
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
			u.own[program] = &Usage{ports: map[int]bool{}, udp: map[int]bool{}}
		}
		u.own[program].Merge(own)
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
func (u *Usage) Programs() []string { return sortedNames(u.programs) }

// Ports and UDPPorts are what those programs listen on, in order.
func (u *Usage) Ports() []int    { return sortedPorts(u.ports) }
func (u *Usage) UDPPorts() []int { return sortedPorts(u.udp) }

// ByProgram is what each program that listens listens on, in the order of
// their names.
func (u *Usage) ByProgram() []hostreport.ProgramPorts {
	listening := []hostreport.ProgramPorts{}
	for _, program := range sortedNames(u.programs) {
		if own := u.own[program]; own != nil {
			listening = append(listening, hostreport.ProgramPorts{Program: program, Ports: own.Ports(), UDPPorts: own.UDPPorts()})
		}
	}
	return listening
}
