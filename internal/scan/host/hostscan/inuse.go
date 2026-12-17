package hostscan

// This file records which programs were using the files the scan found
// (recordUse, from the programs running when the scan was made, see
// host/running), and marks from that which parts of the readiness summary
// are in use (applyUse, which needs only the report).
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
	"github.com/clavesight/clavesight/internal/subject"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// containerStorage are the folders holding container images. A file there
// can be in use inside a container, which is not looked into.
var containerStorage = []string{"/var/lib/docker/", "/var/lib/containers/", "/var/lib/containerd/",
	"/var/lib/lxc/", "/var/lib/lxd/", "/var/snap/", `\programdata\docker\`,
	"/var/lib/incus/", "/run/clavesight-mount-", "/.local/share/containers/", "/var/lib/rancher/", "/.local/share/docker/"}

// collectRunning reads the running programs. It returns nil if they could
// not be read.
func collectRunning(report *hostreport.Report) *running.Result {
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

// watchedFile is a file to look for among the files programs use; folder
// means any file in it counts (a Java installation).
type watchedFile struct {
	path   string
	folder bool
}

// watchedFiles are the files of the report that programs can be seen to
// use. It takes all of them, not only those today's rules count, so that a
// later rule finds what it needs in a saved result.
func watchedFiles(report *hostreport.Report) []watchedFile {
	files := []watchedFile{}
	add := func(path string, folder bool) {
		if path != "" {
			files = append(files, watchedFile{path, folder})
		}
	}
	for _, finder := range list.All().Finders {
		for _, path := range finder.Files(report) {
			add(path, false)
		}
		if folders, ok := finder.(subject.Folders); ok { // any file in one counts (a Java installation)
			for _, path := range folders.Folders(report) {
				add(path, true)
			}
		}
	}
	for _, s := range list.All().Hosts { // the subjects' files that programs use (SChannel's DLL)
		if stacked, ok := s.(subject.Stacked); ok {
			for _, part := range stacked.Stacks(report) {
				add(part.File, part.Folder)
			}
		}
	}
	return files
}

// recordUse fills in report.Running and the use of each watched file.
func recordUse(report *hostreport.Report, files []watchedFile, result running.Result) {
	info := &hostreport.RunningPrograms{
		Seen:       len(result.Processes),
		Hidden:     result.Hidden,
		Protected:  result.Protected,
		Containers: result.Containers,
		Complete:   report.Machine.Administrator == "yes" && result.Hidden == 0,
		Replaced:   []hostreport.ReplacedLibrary{},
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
	record := func(m map[string]*usage, key, program string, process running.Process) {
		if m[key] == nil {
			m[key] = newUsage()
		}
		m[key].add(program, process.Ports, process.UDPPorts)
	}
	for _, process := range result.Processes {
		name := filepath.Base(process.Program)
		for _, file := range append([]string{process.Program}, process.Files...) {
			record(users, same(file), name, process)
		}
		for _, file := range process.Replaced {
			if libfiles.MatchesName(filepath.Base(file)) {
				record(replaced, file, name, process)
				if readFrom, ok := process.ReplacedCopies[file]; ok && copies[file] == "" {
					copies[file] = readFrom
				}
			}
		}
	}

	paths := []string{}
	for path := range replaced {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		u := replaced[path]
		old := hostreport.ReplacedLibrary{Path: path, Programs: sortedNames(u.programs), Ports: sortedPorts(u.ports), UDPPorts: sortedPorts(u.udp)}
		// The running copy may be older than the one now on disk, so it
		// is read where that is still possible.
		if readFrom := copies[path]; readFrom != "" {
			if found, ok, err := libfiles.IdentifyRunning(path, readFrom); err == nil && ok {
				old.Name, old.Version, old.Capabilities = found.Name, found.Version, found.Capabilities
			}
		}
		info.Replaced = append(info.Replaced, old)
	}

	if report.ReadinessFacts == nil {
		report.ReadinessFacts = &hostreport.ReadinessFacts{}
	}
	report.ReadinessFacts.Files = []hostreport.FileUse{}
	done := map[string]bool{}
	for _, file := range files {
		if done[file.path] {
			continue
		}
		done[file.path] = true
		wanted := same(file.path)
		total := newUsage()
		for path, u := range users {
			if path == wanted || (file.folder && strings.HasPrefix(path, wanted+string(filepath.Separator))) {
				total.merge(u)
			}
		}
		if len(total.programs) > 0 {
			report.ReadinessFacts.Files = append(report.ReadinessFacts.Files,
				hostreport.FileUse{Path: file.path, Programs: sortedNames(total.programs), Ports: sortedPorts(total.ports), UDPPorts: sortedPorts(total.udp)})
		}
	}
}

// applyUse sets each part's Use and UsedBy, and returns the parts with one
// added for each old library copy still running. Where the programs were
// not read, nothing is marked.
func applyUse(report *hostreport.Report, parts []readinessPart) []hostreport.PQPart {
	if report.Running == nil {
		return reportParts(parts)
	}
	users := map[string]*usage{}
	if report.ReadinessFacts != nil {
		for _, file := range report.ReadinessFacts.Files {
			users[file.Path] = usageOf(file.Programs, file.Ports, file.UDPPorts)
		}
	}
	for i := range parts {
		part := &parts[i]
		if part.usedFile == "" {
			continue
		}
		total := users[part.usedFile]
		switch {
		case total != nil && total.listening():
			part.Use, part.UsedBy = hostreport.UseListening, total.describe()
		case total != nil:
			part.Use, part.UsedBy = hostreport.UseRunning, total.describe()
		case len(linkedBy(report, part.usedFile)) > 0:
			part.Use, part.UsedBy = hostreport.UseLinked, describeNames(linkedBy(report, part.usedFile))
		default:
			lower := strings.ToLower(part.usedFile)
			if !slices.ContainsFunc(containerStorage, func(folder string) bool { return strings.Contains(lower, folder) }) {
				part.Use = hostreport.UseNotSeen
			}
		}
	}
	return append(reportParts(parts), replacedParts(report.Running.Replaced)...)
}

// replacedParts are the parts for old copies of TLS and SSH libraries
// still running: each is a part of its own.
func replacedParts(replaced []hostreport.ReplacedLibrary) []hostreport.PQPart {
	old := []hostreport.PQPart{}
	for _, was := range replaced {
		for _, finder := range list.All().Finders {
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
					part.PostQuantum, part.Why = hostreport.ReadyYes, "the running copy (read from the programs' memory) has ML-KEM, but its file was replaced: restart the programs using it"
				} else {
					part.Fix = hostreport.FixSettings // a restart, with nothing to install
					part.PostQuantum, part.Why = hostreport.ReadyNo, "the running copy (read from the programs' memory) has no ML-KEM, and its file was replaced: restart the programs using it so they use the one on disk"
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
	u := newUsage()
	for _, path := range paths {
		u.programs[filepath.Base(path)] = true
	}
	return u.describe()
}

// newUsage is a file nobody has been seen using yet.
func newUsage() *usage {
	return &usage{programs: map[string]bool{}, ports: map[int]bool{}, udp: map[int]bool{}}
}

// usageOf is the use recorded in a report.
func usageOf(programs []string, ports, udp []int) *usage {
	u := newUsage()
	for _, program := range programs {
		u.add(program, ports, udp)
	}
	return u
}

// usage collects who uses one file.
type usage struct {
	programs map[string]bool
	ports    map[int]bool // TCP ports listened on
	udp      map[int]bool // UDP ports received on
}

func (u *usage) add(program string, ports, udp []int) {
	u.programs[program] = true
	for _, port := range ports {
		u.ports[port] = true
	}
	for _, port := range udp {
		u.udp[port] = true
	}
}

// listening says whether a program using the file accepts connections or
// packets from other machines, over TCP or UDP.
func (u *usage) listening() bool { return len(u.ports) > 0 || len(u.udp) > 0 }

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
}

// describe is, for example, "nginx, postfix; listening on 25, 443", or
// "charon; listening on UDP 500, 4500" (and "on 443 and on UDP 443" for both).
func (u *usage) describe() string {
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
