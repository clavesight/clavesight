package readiness

// This file marks which parts of the readiness summary are in use, from
// what the scan recorded in the report (package hostscan, inuse.go, which
// explains what each mark means).

import (
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// containerStorage are the folders holding container images. A file there
// can be in use inside a container, which is not looked into.
var containerStorage = []string{"/var/lib/docker/", "/var/lib/containers/", "/var/lib/containerd/",
	"/var/lib/lxc/", "/var/lib/lxd/", "/var/snap/", `\programdata\docker\`,
	"/var/lib/incus/", "/run/clavesight-mount-", "/.local/share/containers/", "/var/lib/rancher/", "/.local/share/docker/"}

// ApplyUse sets each part's Use and UsedBy, and returns the parts with one
// added for each old library copy still running. Where the programs were
// not read, nothing is marked.
func ApplyUse(subjects subject.Set, report *hostreport.Report, parts []subject.StackPart) []hostreport.PQPart {
	if report.Running == nil {
		return reportParts(parts)
	}
	users := map[string]*Usage{}
	if report.ReadinessFacts != nil {
		for _, file := range report.ReadinessFacts.Files {
			users[file.Path] = usageOf(file.Programs, file.Ports, file.UDPPorts)
		}
	}
	for i := range parts {
		part := &parts[i]
		if part.File == "" {
			continue
		}
		total := users[part.File]
		switch {
		case total != nil && total.listening():
			part.Use, part.UsedBy = hostreport.UseListening, total.describe()
		case total != nil:
			part.Use, part.UsedBy = hostreport.UseRunning, total.describe()
		case len(linkedBy(report, part.File)) > 0:
			part.Use, part.UsedBy = hostreport.UseLinked, describeNames(linkedBy(report, part.File))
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
			u := usageOf(was.Programs, was.Ports, was.UDPPorts)
			part := hostreport.PQPart{Protocol: protocol, What: "old copy of " + name + " still running", Path: was.Path,
				PostQuantum: hostreport.ReadyUnknown, Why: "replaced on disk, and the running copy could not be read, so not checked: restart the programs using it",
				Use: hostreport.UseRunning, UsedBy: u.describe()}
			if was.Name != "" && (was.Version != "" || hostreport.JudgedByFile[was.Name]) {
				part.What = "old " + hostreport.VersionText(was.Name, was.Version) + " still running"
				if slices.Contains(was.Capabilities, "ML-KEM") {
					part.Ready("the running copy (read from the programs' memory) supports ML-KEM, but its file was replaced: restart the programs using it")
				} else {
					// The fix is a restart, with nothing to install.
					part.NotReadyBySettings("the running copy (read from the programs' memory) has no ML-KEM, and its file was replaced: restart the programs using it so they use the one on disk")
				}
			}
			if u.listening() {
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

// describeNames is, for example, "curl, wget and 40 more": the names of
// the first few files.
func describeNames(paths []string) string {
	u := NewUsage()
	for _, path := range paths {
		u.programs[filepath.Base(path)] = true
	}
	return u.describe()
}

// NewUsage is a file nobody has been seen using yet.
func NewUsage() *Usage {
	return &Usage{programs: map[string]bool{}, ports: map[int]bool{}, udp: map[int]bool{}, own: map[string]*Usage{}}
}

// usageOf is the use recorded in a report.
func usageOf(programs []string, ports, udp []int) *Usage {
	u := NewUsage()
	for _, program := range programs {
		u.Add(program, ports, udp)
	}
	return u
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

// listening says whether a program using the file accepts connections or
// packets from other machines, over TCP or UDP.
func (u *Usage) listening() bool { return len(u.ports) > 0 || len(u.udp) > 0 }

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

// describe is, for example, "nginx, postfix; listening on 25, 443", or
// "charon; listening on UDP 500, 4500" (and "on 443 and on UDP 443" for both).
func (u *Usage) describe() string {
	names := sortedNames(u.programs)
	if len(names) > 5 {
		names = append(names[:5], "and "+strconv.Itoa(len(names)-5)+" more")
	}
	text := strings.Join(names, ", ")
	where := []string{}
	if list := portList(u.ports); list != "" {
		where = append(where, list)
	}
	if list := portList(u.udp); list != "" {
		where = append(where, "UDP "+list)
	}
	if len(where) > 0 {
		text += "; listening on " + strings.Join(where, " and on ")
	}
	return text
}

// portList is the ports in order, "25, 443", the first eight if there are
// more. It is "" for none.
func portList(set map[int]bool) string {
	list := []string{}
	for _, port := range sortedPorts(set) {
		list = append(list, strconv.Itoa(port))
	}
	if len(list) > 8 {
		list = append(list[:8], "...")
	}
	return strings.Join(list, ", ")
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
