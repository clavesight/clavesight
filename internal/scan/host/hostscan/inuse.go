package hostscan

// This file records which programs were using the files the scan found
// (recordUse, from the programs running when the scan was made, see
// host/running). From that, judge/readiness marks which parts of the
// readiness summary are in use (ApplyUse, which needs only the report).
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
// in use; Overall (package judge/readiness) applies that. "Linked" counts as in use:
// the programs can be started at any time.

import (
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/goprog"
)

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
	for _, finder := range subjects.Finders {
		for _, path := range finder.Files(report) {
			add(path, false)
		}
		if folders, ok := finder.(subject.Folders); ok { // any file in one counts (a Java installation)
			for _, path := range folders.Folders(report) {
				add(path, true)
			}
		}
	}
	for _, s := range subjects.Hosts { // the subjects' files that programs use (SChannel's DLL)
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
		Seen:      len(result.Processes),
		Hidden:    result.Hidden,
		Protected: result.Protected,

		DebugPrivilegeOff: result.DebugPrivilegeOff,

		Containers: result.Containers,
		Complete:   report.Machine.Administrator.IsYes() && result.Hidden == 0,
		Replaced:   []hostreport.ReplacedLibrary{},

		JavaPrograms: []hostreport.JavaProgram{},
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
	users := map[string]*readiness.Usage{}
	replaced := map[string]*readiness.Usage{} // old copies still loaded
	copies := map[string]string{}             // where each old copy can be read, if anywhere
	record := func(m map[string]*readiness.Usage, key, program string, process running.Process) {
		if m[key] == nil {
			m[key] = readiness.NewUsage()
		}
		m[key].Add(program, process.Ports, process.UDPPorts)
	}
	for _, process := range result.Processes {
		name := filepath.Base(process.Program)
		if process.JavaName != "" {
			// Every Java program is "java"; what it is called says more.
			name = process.JavaName
			info.JavaPrograms = addJavaProgram(info.JavaPrograms, process, javaInstallationOf(process, report.Java, same))
		}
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

	markGoSettings(report, result.Processes, same)
	markJavaSettings(report, result.Processes, same) // runtime.go
	readRunningConfigs(report, result.Processes)
	noteSettingsUnread(report, &result)

	paths := []string{}
	for path := range replaced {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		u := replaced[path]
		old := hostreport.ReplacedLibrary{Path: path, Programs: u.Programs(), Ports: u.Ports(), UDPPorts: u.UDPPorts(), ProgramPorts: u.ByProgram()}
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
		total := readiness.NewUsage()
		for path, u := range users {
			if path == wanted || (file.folder && strings.HasPrefix(path, wanted+string(filepath.Separator))) {
				total.Merge(u)
			}
		}
		if len(total.Programs()) > 0 {
			report.ReadinessFacts.Files = append(report.ReadinessFacts.Files,
				hostreport.FileUse{Path: file.path, Programs: total.Programs(), Ports: total.Ports(), UDPPorts: total.UDPPorts(), ProgramPorts: total.ByProgram()})
		}
	}
}

// markGoSettings gives each Go program the GODEBUG settings its running copies
// have (running.Process.GODEBUG), so that it is judged by what it does when
// run. A copy with no setting counts too, as it behaves as the file says.
func markGoSettings(report *hostreport.Report, processes []running.Process, same func(string) string) {
	byProgram := map[string][]string{}
	for _, process := range processes {
		path := same(process.Program)
		byProgram[path] = append(byProgram[path], process.GODEBUG)
	}
	for i := range report.GoPrograms {
		g := &report.GoPrograms[i]
		var environments []string
		for _, path := range append([]string{g.Path}, g.OtherPaths...) {
			environments = append(environments, byProgram[same(path)]...)
		}
		goprog.ApplyRunning(g, environments)
	}
}

// markGoUnchecked notes, on each Go program that uses TLS, why the GODEBUG
// setting of a running copy may have been missed. goos is the system scanned
// and result the running programs, nil if they could not be listed.
//
// Without root another user's process cannot even be told apart, so every
// program is noted then, not only those seen running.
func markGoUnchecked(report *hostreport.Report, result *running.Result, goos string) {
	unread := map[string]bool{}
	if result != nil {
		for _, process := range result.Processes {
			if process.EnvironmentUnread {
				unread[samePath(process.Program)] = true
			}
		}
	}
	for i := range report.GoPrograms {
		g := &report.GoPrograms[i]
		if !g.UsesTLS {
			continue
		}
		switch {
		case goos != "linux" && goos != "windows" && goos != "freebsd":
			g.RunningUnchecked = "clavesight does not read it on this system"
		case result == nil:
			g.RunningUnchecked = "running programs could not be listed"
		case containers.Top(g.Path) != "":
			g.RunningUnchecked = "copies in containers are not looked at"
		case !report.Machine.Administrator.IsYes() && goos == "windows":
			g.RunningUnchecked = "the scan was not run as administrator"
		case !report.Machine.Administrator.IsYes():
			g.RunningUnchecked = "the scan was not run as root"
		case result.Hidden > 0 || slices.ContainsFunc(result.Refused,
			func(name string) bool { return strings.EqualFold(name, filepath.Base(g.Path)) }) || slices.ContainsFunc(append([]string{g.Path}, g.OtherPaths...),
			func(path string) bool { return unread[samePath(path)] }):
			g.RunningUnchecked = "some running programs could not be read"
		}
	}
}

// javaInstallationOf gives the Java installation a process runs: the one its
// program is in, or else one it has loaded a file from. A service wrapper
// (Tomcat's tomcat11.exe) is not part of a Java, and loads its jvm.dll.
func javaInstallationOf(process running.Process, installations []hostreport.Java, same func(string) string) string {
	if path := installationOf(same(process.Program), installations, same); path != "" {
		return path
	}
	for _, file := range process.Files {
		name := strings.ToLower(filepath.Base(file))
		if name == "jvm.dll" || name == "libjvm.so" {
			return installationOf(same(file), installations, same)
		}
	}
	return ""
}

// installationOf gives the Java installation (its folder) that a program file
// is in, "" if it is in none of them. program has been through same.
func installationOf(program string, installations []hostreport.Java, same func(string) string) string {
	for _, j := range installations {
		if folder := same(j.Path); strings.HasPrefix(program, folder+string(filepath.Separator)) {
			return j.Path
		}
	}
	return ""
}

// addJavaProgram adds a running Java program to the list, or counts one more
// process of it, and the ports it listens on, if it is there already.
func addJavaProgram(programs []hostreport.JavaProgram, process running.Process, installation string) []hostreport.JavaProgram {
	for i := range programs {
		p := &programs[i]
		if p.Name == process.JavaName && p.Path == process.JavaPath && p.Installation == installation {
			p.Processes++
			p.Ports = mergePorts(p.Ports, process.Ports)
			return programs
		}
	}
	return append(programs, hostreport.JavaProgram{Name: process.JavaName, NameFrom: process.JavaNameFrom, Path: process.JavaPath,
		Installation: installation, Ports: mergePorts(nil, process.Ports), Processes: 1})
}

// mergePorts adds ports to a sorted list of them, without repeats.
func mergePorts(have, more []int) []int {
	ports := append([]int{}, have...)
	for _, port := range more {
		if !slices.Contains(ports, port) {
			ports = append(ports, port)
		}
	}
	slices.Sort(ports)
	return ports
}
