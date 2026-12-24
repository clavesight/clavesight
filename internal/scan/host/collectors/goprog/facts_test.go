package goprog

import (
	"debug/buildinfo"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/subject/goprog"

	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/subject"
)

// What is read from a program's build information.
func TestDescribe(t *testing.T) {
	build := func(version string, settings ...string) *buildinfo.BuildInfo {
		info := &buildinfo.BuildInfo{GoVersion: version}
		for _, setting := range settings {
			key, value, _ := strings.Cut(setting, "=")
			info.Settings = append(info.Settings, debug.BuildSetting{Key: key, Value: value})
		}
		return info
	}
	full := build("go1.25.1", "DefaultGODEBUG=tlsmlkem=0,tls3des=1", "GOFIPS140=v1.0.0", "-compiler=gc")
	full.Main = debug.Module{Path: "example.com/tool", Version: "v1.2.3"}
	full.Deps = []*debug.Module{{Path: "golang.org/x/crypto", Version: "v0.40.0"}, {Path: "example.com/other", Version: "v1.0.0"},
		{Path: "golang.org/x/crypto/x509roots/fallback"}}
	want := Program{Path: "/t", GoVersion: "go1.25.1", MainModule: "example.com/tool", Version: "v1.2.3", RootList: true,
		DefaultGODEBUG: "tlsmlkem=0,tls3des=1", FIPSModule: "v1.0.0",
		CryptoModules: []string{"golang.org/x/crypto v0.40.0", "golang.org/x/crypto/x509roots/fallback"}}
	if got := describe("/t", full); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	for _, test := range []struct {
		build  *buildinfo.BuildInfo
		fips   string
		boring bool
	}{
		{build("go1.25.1"), "", false},
		{build("go1.25.1", "GOFIPS140=off"), "", false},
		{build("go1.25.1", "GOFIPS140=latest"), "latest", false},
		{build("go1.22.1", "GOEXPERIMENT=boringcrypto"), "", true},
		{build("go1.22.1 X:boringcrypto"), "", true},
	} {
		if got := describe("/t", test.build); got.FIPSModule != test.fips || got.BoringCrypto != test.boring || got.RootList {
			t.Errorf("%+v: %+v", test.build, got)
		}
	}
}

// Files that are not worth reading, or are not Go programs.
func TestReadOthers(t *testing.T) {
	folder := t.TempDir()
	file := func(name string, size int64) string {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, nil, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(path, size); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, path := range []string{file("small", 100), file("zeros", minimumSize), folder, filepath.Join(folder, "gone")} {
		if program, isGo := Read(path); isGo || !reflect.DeepEqual(program, Program{}) {
			t.Errorf("%s was taken for a Go program: %+v", path, program)
		}
	}
	if containsText(filepath.Join(folder, "gone"), []byte("x")) {
		t.Error("text found in a file that is not there")
	}
}

// Which files the disk search offers.
func TestWants(t *testing.T) {
	folder := t.TempDir()
	for name, mode := range map[string]fs.FileMode{"run": 0o755, "group": 0o610, "data": 0o644, "tool.EXE": 0o644, "lib.dll": 0o644} {
		os.WriteFile(filepath.Join(folder, name), nil, mode)
	}
	entries, _ := os.ReadDir(folder)
	got := []string{}
	for _, entry := range entries {
		if (Collector{}).Wants(filepath.Join(folder, entry.Name()), entry) {
			got = append(got, entry.Name())
		}
	}
	want := "group run"
	if runtime.GOOS == "windows" {
		want = "tool.EXE"
	}
	if strings.Join(got, " ") != want {
		t.Errorf("wants %q, want %q", got, want)
	}
	// A file deleted before it is looked at.
	os.RemoveAll(folder)
	if runtime.GOOS != "windows" && (Collector{}).Wants(filepath.Join(folder, "run"), entries[len(entries)-2]) {
		t.Error("wants a file that is gone")
	}
}

// noted records what is noted.
type noted struct{ notes []string }

func (n *noted) Note(topic subject.Topic, path string) {
	n.notes = append(n.notes, string(topic)+" "+path)
}
func (n *noted) Unreadable() {}

// A Go program is added under its path on the machine, and one that carries
// Go's root certificates is noted, unless it is in a container.
func TestRecognise(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	report, found := &hostreport.Report{}, &noted{}
	if (goprog.Finder{}).Present(report) {
		t.Error("an empty report has Go programs")
	}
	for path, full := range map[string]string{"/usr/bin/tool": self, "/usr/bin/text": "goprog.go"} {
		if (Collector{}).Recognise(report, path, full, found) {
			t.Errorf("%s was kept from the other finders", path)
		}
	}
	if len(report.GoPrograms) != 1 || report.GoPrograms[0].Path != "/usr/bin/tool" || !strings.HasPrefix(report.GoPrograms[0].GoVersion, "go1.") || !(goprog.Finder{}).Present(report) {
		t.Fatalf("%+v", report.GoPrograms)
	}
	const inside = "/var/lib/docker/overlay2/0123/diff/usr/bin/tool"
	addProgram(report, Program{RootList: true}, "/opt/a", found)
	addProgram(report, Program{RootList: true}, inside, found)
	addProgram(report, Program{}, "/opt/b", found)
	if got := strings.Join(found.notes, ","); got != "go-root-list /opt/a" {
		t.Errorf("noted %q", got)
	}
	if got, want := strings.Join(Collector{}.Paths(report), ","), "/usr/bin/tool,/opt/a,"+inside+",/opt/b"; got != want {
		t.Errorf("files %s", got)
	}
	owner := &softwarereport.Package{Name: "a"}
	Collector{}.SetPackage(report, "/opt/a", owner)
	for _, g := range report.GoPrograms {
		if (g.Package == owner) != (g.Path == "/opt/a") {
			t.Errorf("%s: package %v", g.Path, g.Package)
		}
	}
}

// Copies under a program's other names count, and GODEBUG is asked for only
// of Go programs.
func TestStarted(t *testing.T) {
	report := &hostreport.Report{GoPrograms: []goreport.Program{{Path: "/a", OtherPaths: []string{"/Link"}, UsesTLS: true}, {Path: "/z", UsesTLS: true}}}
	report.Machine.Administrator = scalar.Yes
	Collector{}.MarkStarted(report, subject.StartedPrograms{System: "linux", Same: strings.ToLower, Result: &processreport.Result{Processes: []processreport.Process{
		{Program: "/LINK", Settings: map[string]string{"GODEBUG": "tlsmlkem=0"}}, {Program: "/link", EnvironmentUnread: true}, {Program: "/link"}, {Program: "/z"}}}})
	if a, z := report.GoPrograms[0].RunningUnchecked, report.GoPrograms[1].RunningUnchecked; a != goreport.UncheckedUnread || z != "" {
		t.Errorf("one copy of the first could not be read: %q, %q", a, z)
	}
	if got := report.GoPrograms[0].RunningGODEBUG; len(got) != 1 {
		t.Errorf("run under another name: %q", got)
	}
	report.GoPrograms[0].Path = "/var/lib/docker/overlay2/0123/diff/a"
	Collector{}.MarkStarted(report, subject.StartedPrograms{System: "linux", Same: strings.ToLower, Result: &processreport.Result{}})
	if got := report.GoPrograms[0].RunningUnchecked; got != "" {
		t.Errorf("in an image that no container runs: %q", got)
	}
	Collector{}.MarkStarted(report, subject.StartedPrograms{System: "freebsd", Same: strings.ToLower, Result: &processreport.Result{}})
	if got := report.GoPrograms[0].RunningUnchecked; got != goreport.UncheckedContainer {
		t.Errorf("in an image, on a system whose containers are not looked at: %q", got)
	}
	setting := Collector{}.StartSettings()[0]
	self, _ := os.Executable()
	if !setting.UsedBy(processreport.Program{File: self}) || setting.UsedBy(processreport.Program{File: "goprog.go"}) {
		t.Error("which programs are asked for GODEBUG")
	}
	if got := setting.Value(processreport.Start{Variables: map[string]string{"GODEBUG": "a=1, b=2,?"}}); got != "a=1,b=2" {
		t.Errorf("value %q", got)
	}
	if got := cleanGODEBUG(strings.Repeat("a=1,", 200)); len(got) != maxGODEBUG-1 {
		t.Errorf("%d bytes kept", len(got))
	}
}

// Each setting is recorded once, in order, and a copy without one is noted. A
// program that does not use TLS takes no notice of them.
func TestMarkRunning(t *testing.T) {
	g := goreport.Program{UsesTLS: true}
	markRunning(&g, []string{"tlsmlkem=0", "", "tls3des=1", "tlsmlkem=0"})
	if !g.RunningWithout || strings.Join(g.RunningGODEBUG, " ") != "tls3des=1 tlsmlkem=0" {
		t.Errorf("%v %q", g.RunningWithout, g.RunningGODEBUG)
	}
	g = goreport.Program{GoVersion: "go1.25.3"}
	markRunning(&g, []string{"tlsmlkem=1", ""})
	if g.RunningWithout || len(g.RunningGODEBUG) != 0 {
		t.Errorf("a program with no TLS changed: %+v", g)
	}
}
