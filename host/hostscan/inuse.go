package hostscan

// This file marks which parts of the readiness summary are in use, from
// the programs running when the scan was made (host/running).
//
// Only parts that are a file or folder can be marked: a library, a Go
// program, a Java installation. Each is "listening" (a program using it
// accepts connections from other machines), "running" (a program using it
// is running), "linked" (nothing using it is running, but programs on the
// disk need it: a stopped service, a nightly job, a tool; see package
// linking) or "not seen". Parts that are settings (SSH server
// configuration, .NET) are left unmarked, and always count.
//
// "Not seen" lowers a part's weight only when the whole picture was seen
// (as root or administrator) and something else for the same protocol is
// in use; overall (readiness.go) applies that. "Linked" counts as in use:
// the programs can be started at any time.

import (
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/host/libfiles"
	"github.com/clavesight/clavesight/host/running"
)

// How a part is used.
const (
	UseListening = "listening"
	UseRunning   = "running"
	UseLinked    = "linked"
	UseNotSeen   = "not seen"
)

// RunningPrograms says how much of what is running could be seen.
type RunningPrograms struct {
	Seen       int `json:"seen"`
	Hidden     int `json:"hidden"`               // could not be read
	Protected  int `json:"protected,omitempty"`  // Windows protected processes
	Containers int `json:"containers,omitempty"` // in containers, left out

	// Complete is true if everything could be seen, so "not seen" means
	// something.
	Complete bool `json:"complete"`

	// Replaced lists cryptography libraries replaced on disk that programs
	// still run the old copy of.
	Replaced []ReplacedLibrary `json:"replaced"`
}

// ReplacedLibrary is an updated library whose old copy is still loaded.
type ReplacedLibrary struct {
	Path     string   `json:"path"`
	Programs []string `json:"programs"` // restart these
}

// containerStorage are the folders holding container images. A file there
// can be in use inside a container, which is not looked into.
var containerStorage = []string{"/var/lib/docker/", "/var/lib/containers/", "/var/lib/containerd/",
	"/var/lib/lxc/", "/var/lib/lxd/", "/var/snap/", `\programdata\docker\`,
	"/var/lib/incus/", "/run/clavesight-mount-", "/.local/share/containers/", "/var/lib/rancher/", "/.local/share/docker/"}

// collectRunning reads the running programs. It returns nil if they could
// not be read.
func collectRunning(report *Report) *running.Result {
	result, err := running.Read()
	if err != nil {
		report.Notes = append(report.Notes,
			"Running programs were not checked ("+err.Error()+"), so every find counts in the readiness summary.")
		return nil
	}
	return &result
}

// samePath puts a path in a form that can be compared: links followed,
// and on Windows in lower case.
func samePath(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	if runtime.GOOS == "windows" {
		path = strings.ToLower(path)
	}
	return path
}

// markUse fills in report.Running and each part's Use and UsedBy, and
// returns the parts with one added for each old library copy still running.
func markUse(report *Report, parts []PQPart, result running.Result) []PQPart {
	info := &RunningPrograms{
		Seen:       len(result.Processes),
		Hidden:     result.Hidden,
		Protected:  result.Protected,
		Containers: result.Containers,
		Complete:   report.Machine.Administrator == "yes" && result.Hidden == 0,
		Replaced:   []ReplacedLibrary{},
	}
	report.Running = info

	// Who uses each file. Many processes share paths, so each path is
	// looked at once.
	known := map[string]string{}
	same := func(path string) string {
		if _, ok := known[path]; !ok {
			known[path] = samePath(path)
		}
		return known[path]
	}
	users := map[string]*usage{}
	replaced := map[string]*usage{} // old copies still loaded
	copies := map[string]string{}   // where each old copy can be read, if anywhere
	record := func(m map[string]*usage, key, program string, ports []int) {
		if m[key] == nil {
			m[key] = &usage{programs: map[string]bool{}, ports: map[int]bool{}}
		}
		m[key].add(program, ports)
	}
	for _, process := range result.Processes {
		name := filepath.Base(process.Program)
		for _, file := range append([]string{process.Program}, process.Files...) {
			record(users, same(file), name, process.Ports)
		}
		for _, file := range process.Replaced {
			if libfiles.MatchesName(filepath.Base(file)) {
				record(replaced, file, name, process.Ports)
				if readFrom, ok := process.ReplacedCopies[file]; ok && copies[file] == "" {
					copies[file] = readFrom
				}
			}
		}
	}

	// An old copy is a part of its own: it may be older than the one now on
	// disk. Where the running copy can still be read, it is judged like any
	// library; where not, what it can do is not known.
	old := []PQPart{}
	paths := []string{}
	for path := range replaced {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		u := replaced[path]
		info.Replaced = append(info.Replaced, ReplacedLibrary{Path: path, Programs: sortedNames(u.programs)})
		for prefix, library := range replacedStacks {
			if !strings.HasPrefix(filepath.Base(path), prefix) {
				continue
			}
			part := PQPart{Protocol: library.protocol, What: "old copy of " + library.name + " still running", Path: path,
				PostQuantum: ReadyUnknown, Why: "replaced on disk, and the running copy could not be read, so not checked: restart the programs using it",
				Use: UseRunning, UsedBy: u.describe()}
			if readFrom := copies[path]; readFrom != "" {
				if found, ok, err := libfiles.IdentifyRunning(path, readFrom); err == nil && ok && (found.Version != "" || judgedByFile[found.Name]) {
					part.What = "old " + versionText(found.Name, found.Version) + " still running"
					if slices.Contains(found.Capabilities, "ML-KEM") {
						part.PostQuantum, part.Why = ReadyYes, "the running copy (read from the programs' memory) has ML-KEM, but its file was replaced: restart the programs using it"
					} else {
						part.PostQuantum, part.Why = ReadyNo, "the running copy (read from the programs' memory) has no ML-KEM, and its file was replaced: restart the programs using it so they use the one on disk"
					}
				}
			}
			if len(u.ports) > 0 {
				part.Use = UseListening
			}
			old = append(old, part)
		}
	}

	for i := range parts {
		part := &parts[i]
		if part.usedFile == "" {
			continue
		}
		wanted := same(part.usedFile)
		total := &usage{programs: map[string]bool{}, ports: map[int]bool{}}
		for path, u := range users {
			// A folder (a Java installation) is used if a file in it is.
			if path == wanted || (part.usedFolder && strings.HasPrefix(path, wanted+string(filepath.Separator))) {
				total.merge(u)
			}
		}
		switch {
		case len(total.ports) > 0:
			part.Use, part.UsedBy = UseListening, total.describe()
		case len(total.programs) > 0:
			part.Use, part.UsedBy = UseRunning, total.describe()
		case len(linkedBy(report, part.usedFile)) > 0:
			part.Use, part.UsedBy = UseLinked, describeNames(linkedBy(report, part.usedFile))
		default:
			lower := strings.ToLower(part.usedFile)
			if !slices.ContainsFunc(containerStorage, func(folder string) bool { return strings.Contains(lower, folder) }) {
				part.Use = UseNotSeen
			}
		}
	}
	return append(parts, old...)
}

// linkedBy gives the programs and modules on the disk that need a
// library file: its LinkedBy, filled in by the disk search
// (disksearch.go). Other parts (programs, folders) give nothing.
func linkedBy(report *Report, path string) []string {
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
	names := map[string]bool{}
	for _, path := range paths {
		names[filepath.Base(path)] = true
	}
	u := &usage{programs: names, ports: map[int]bool{}}
	return u.describe()
}

// replacedStacks are the TLS and SSH libraries, by the start of their file
// names.
var replacedStacks = map[string]struct{ name, protocol string }{
	"libcrypto.": {"OpenSSL", "TLS"},
	"libgnutls.": {"GnuTLS", "TLS"},
	"libnss3.":   {"NSS", "TLS"},
	"libssh.":    {"libssh", "SSH"},
}

// usage collects who uses one file.
type usage struct {
	programs map[string]bool
	ports    map[int]bool
}

func (u *usage) add(program string, ports []int) {
	u.programs[program] = true
	for _, port := range ports {
		u.ports[port] = true
	}
}

func (u *usage) merge(other *usage) {
	for program := range other.programs {
		u.programs[program] = true
	}
	for port := range other.ports {
		u.ports[port] = true
	}
}

// describe is, for example, "nginx, postfix; ports 25, 443".
func (u *usage) describe() string {
	names := sortedNames(u.programs)
	if len(names) > 5 {
		names = append(names[:5], "and "+strconv.Itoa(len(names)-5)+" more")
	}
	text := strings.Join(names, ", ")
	ports := []int{}
	for port := range u.ports {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	if len(ports) > 0 {
		list := []string{}
		for _, port := range ports {
			list = append(list, strconv.Itoa(port))
		}
		if len(list) > 8 {
			list = append(list[:8], "...")
		}
		text += "; listening on " + strings.Join(list, ", ")
	}
	return text
}

func sortedNames(set map[string]bool) []string {
	names := []string{}
	for name := range set {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
