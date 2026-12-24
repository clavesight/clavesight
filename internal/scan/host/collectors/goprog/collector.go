package goprog

// The programs in the disk search, which offers every executable file, and which
// package each belongs to.

import (
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfinds"
	"github.com/clavesight/clavesight/internal/subject"
)

// Collector finds the Go programs. It holds nothing.
type Collector struct{}

var (
	_ subject.Recogniser = Collector{}
	_ subject.Filed      = Collector{}
	_ subject.Owned      = Collector{}
	_ subject.Started    = Collector{}
)

// Wants says whether a file is worth checking for a Go program: on Windows
// a .exe, elsewhere a file marked executable.
func (Collector) Wants(path string, entry fs.DirEntry) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Ext(entry.Name()), ".exe")
	}
	info, err := entry.Info()
	return err == nil && info.Mode().Perm()&0o111 != 0
}

// Recognise reads the file; a Go program is added to the report. A Go
// program that carries Go's list of root certificates is noted for the trust
// stores (not one inside a container, whose roots are not the machine's). The
// file is not taken: a Go program can have OpenSSL built in too.
func (Collector) Recognise(report *hostreport.Report, path, full string, found subject.Found) bool {
	program, isGo := Read(full)
	if !isGo {
		return false
	}
	addProgram(report, program, path, found)
	return false
}

// addProgram adds a Go program to the report under its path on the machine.
func addProgram(report *hostreport.Report, program Program, path string, found subject.Found) {
	program.Path = path
	report.GoPrograms = append(report.GoPrograms, reportProgram(program))
	if program.RootList && containerpaths.Top(path) == "" {
		found.Note(rootfinds.GoLists, path)
	}
}

// reportProgram turns a Go program into the report's form.
func reportProgram(p Program) goreport.Program {
	return goreport.Program{
		Path: p.Path, GoVersion: p.GoVersion, MainModule: p.MainModule, Version: p.Version,
		UsesTLS: p.UsesTLS, DefaultGODEBUG: p.DefaultGODEBUG, CryptoModules: p.CryptoModules,
		FIPSModule: p.FIPSModule, BoringCrypto: p.BoringCrypto, OpenSSL: p.OpenSSL,
	}
}

// Files are the programs.
func (Collector) Files(report *hostreport.Report) []string {
	paths := []string{}
	for _, g := range report.GoPrograms {
		paths = append(paths, g.Path)
	}
	return paths
}

// Paths are the programs too: any can belong to a package.
func (Collector) Paths(report *hostreport.Report) []string { return Collector{}.Files(report) }

// SetPackage records the package that owns a program.
func (Collector) SetPackage(report *hostreport.Report, path string, p *softwarereport.Package) {
	for i := range report.GoPrograms {
		if report.GoPrograms[i].Path == path {
			report.GoPrograms[i].Package = p
		}
	}
}
