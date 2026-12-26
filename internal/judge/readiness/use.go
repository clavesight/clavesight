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
	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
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
		case part.Idle != "":
			if part.Idle != subject.IdleNotKnown {
				part.Use = part.Idle
			}
		default:
			lower := strings.ToLower(part.File)
			inStorage := func(folder string) bool { return strings.Contains(lower, folder) }
			// Top knows the layers in a folder of any other name.
			if containerpaths.Top(part.File) == "" && !slices.ContainsFunc(containerStorage, inStorage) {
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
				part.What = "old " + softwarereport.VersionText(was.Name, was.Version) + " still running"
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

func sortedNames(set map[string]bool) []string {
	names := []string{}
	for name := range set {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
