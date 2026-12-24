package dotnetprog

// The programs in the disk search, which offers every .exe file on Windows.

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/dotnetreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/dotnetprog"
)

// Collector finds the .NET Framework programs. It holds nothing.
type Collector struct{}

var (
	_ subject.Recogniser = Collector{}
	_ subject.Filed      = Collector{}
)

// Wants says whether a file is worth checking: a .exe, on Windows (the
// .NET Framework is Windows only).
func (Collector) Wants(path string, entry fs.DirEntry) bool {
	return runtime.GOOS == "windows" && strings.EqualFold(filepath.Ext(entry.Name()), ".exe")
}

// Recognise reads the file. A .NET Framework program is taken, whether or
// not it is listed: the search does not look at it further. It is listed
// only if it stays below TLS 1.3 and is not in the Windows folder, whose
// programs follow the installed framework and are not the machine's own
// software.
func (Collector) Recognise(report *hostreport.Report, path, full string, found subject.Found) bool {
	program, isDotNet := Read(full)
	if !isDotNet {
		return false
	}
	if below, why := program.StaysBelowTLS13(report.DotNet); below && !underSystemRoot(full) {
		report.DotNetPrograms = append(report.DotNetPrograms, dotnetreport.Program{
			Path: path, Target: program.Target, Config: program.Config, Why: why,
			Primitives: []string{dotnetprog.PrimitiveBelowTLS13}})
	}
	return true
}

// underSystemRoot says whether a file is in the Windows folder.
func underSystemRoot(path string) bool {
	root := os.Getenv("SystemRoot")
	return root != "" && strings.HasPrefix(strings.ToLower(path), strings.ToLower(root)+string(filepath.Separator))
}

// Files are the listed programs.
func (Collector) Files(report *hostreport.Report) []string {
	paths := []string{}
	for _, d := range report.DotNetPrograms {
		paths = append(paths, d.Path)
	}
	return paths
}
