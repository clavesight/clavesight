package goprog

import (
	"debug/buildinfo"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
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

// Go 1.27 removed three of the settings (go.dev/doc/godebug).
func TestRemovedSettings(t *testing.T) {
	all := map[string]string{"tls10server": "1", "tlsrsakex": "1", "tls3des": "1", "x509sha1": "1", "tlssha1": "1", "rsa1024min": "0"}
	for version, want := range map[int]int{23: 6, 24: 5, 26: 5, 27: 2} {
		allowedNow := 0
		for _, check := range checks(version, all) {
			if check.Status == allowed {
				allowedNow++
			}
		}
		if allowedNow != want {
			t.Errorf("Go 1.%d allows %d, want %d", version, allowedNow, want)
		}
	}
	if got := statuses(checks(25, map[string]string{"tls3des": "0"})); !strings.Contains(got, "3DES cipher suites=disabled (tls3des=0)") {
		t.Errorf("switched off: %s", got)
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
		if (Finder{}).Wants(filepath.Join(folder, entry.Name()), entry) {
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
	if runtime.GOOS != "windows" && (Finder{}).Wants(filepath.Join(folder, "run"), entries[len(entries)-2]) {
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
	if (Finder{}).Present(report) {
		t.Error("an empty report has Go programs")
	}
	for path, full := range map[string]string{"/usr/bin/tool": self, "/usr/bin/text": "goprog.go"} {
		if (Finder{}).Recognise(report, path, full, found) {
			t.Errorf("%s was kept from the other finders", path)
		}
	}
	if len(report.GoPrograms) != 1 || report.GoPrograms[0].Path != "/usr/bin/tool" || !strings.HasPrefix(report.GoPrograms[0].GoVersion, "go1.") || !(Finder{}).Present(report) {
		t.Fatalf("%+v", report.GoPrograms)
	}
	const inside = "/var/lib/docker/overlay2/0123/diff/usr/bin/tool"
	addProgram(report, Program{RootList: true}, "/opt/a", found)
	addProgram(report, Program{RootList: true}, inside, found)
	addProgram(report, Program{}, "/opt/b", found)
	if got := strings.Join(found.notes, ","); got != "go-root-list /opt/a" {
		t.Errorf("noted %q", got)
	}
	if got, want := strings.Join(Finder{}.Paths(report), ","), "/usr/bin/tool,/opt/a,"+inside+",/opt/b"; got != want {
		t.Errorf("files %s", got)
	}
	owner := &softwarereport.Package{Name: "a"}
	Finder{}.SetPackage(report, "/opt/a", owner)
	for _, g := range report.GoPrograms {
		if (g.Package == owner) != (g.Path == "/opt/a") {
			t.Errorf("%s: package %v", g.Path, g.Package)
		}
	}
}

// strict rejects whatever has the primitive "bad", and lists what it is told.
type strict struct {
	subject.Classifier
	subject.HostFindings
	lines []string
}

func (s *strict) Classify(protocol, name string, primitives []string) judgement.Verdict {
	if strings.Contains(strings.Join(primitives, ","), "bad") {
		return judgement.Verdict{Classification: nonCompliant}
	}
	return judgement.Verdict{Classification: "compliant"}
}
func (s *strict) add(kind, item, more string, v judgement.Verdict) {
	s.lines = append(s.lines, fmt.Sprintf("%s|%s|%s|%s", kind, item, more, v.Classification))
}
func (s *strict) Judge(part, item string, v judgement.Verdict) { s.add(part, item, "", v) }
func (s *strict) NoteItem(item string, v judgement.Verdict)    { s.add("item", item, "", v) }
func (s *strict) NoteAbout(item, problem string, v judgement.Verdict) {
	s.add("about", item, problem, v)
}

// columns writes a COMPLIANCE cell.
type columns struct{ subject.Drawing }

func (columns) PolicyColumn(v judgement.Verdict, also []string) string {
	return v.Classification + "+" + strings.Join(also, ",")
}

// judged is a report of two programs: one that allows an old behaviour the
// policy rejects, one it accepts and one that is off; and one without TLS.
func judged() *hostreport.Report {
	return &hostreport.Report{GoPrograms: []goreport.Program{
		{Path: "/a", GoVersion: "go1.25.1", UsesTLS: true, Primitives: []string{"good"}, Checks: []settingreport.Check{
			{Name: "old", Status: allowed, Setting: "old=1", Primitives: []string{"bad"}},
			{Name: "fine", Status: allowed, Setting: "fine=1"},
			{Name: "off", Status: "disabled", Primitives: []string{"bad"}},
		}},
		{Path: "/b", GoVersion: "go1.25.1"},
	}}
}

func TestJudgeAndRows(t *testing.T) {
	report, policy := judged(), &strict{}
	Finder{}.Judge(report, policy, policy)
	item := settingreport.CheckItem("/a", "old")
	want := []string{
		goreport.PartGoProgram + "|/a||compliant", "item|Go program /a (go1.25.1)||compliant",
		goreport.PartGoCheck + "|" + item + "||non-compliant", "about|Go program /a (go1.25.1)|allows old (old=1)|non-compliant",
		goreport.PartGoCheck + "|" + settingreport.CheckItem("/a", "fine") + "||compliant", "about|Go program /a (go1.25.1)|allows fine (fine=1)|compliant",
	}
	if strings.Join(policy.lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(policy.lines, "\n"), strings.Join(want, "\n"))
	}

	verdict := func(part, item, class string) judgement.Item {
		return judgement.Item{Part: part, Item: item, Classification: class}
	}
	verdicts := &judgement.Report{Items: []judgement.Item{verdict(goreport.PartGoProgram, "/a", "compliant"), verdict(goreport.PartGoCheck, item, nonCompliant),
		verdict(goreport.PartGoCheck, settingreport.CheckItem("/a", "fine"), "compliant"), verdict(goreport.PartGoCheck, settingreport.CheckItem("/a", "off"), nonCompliant)}}
	rows := Finder{}.Rows(report, verdicts, columns{})
	if rows.Compliance["/a"] != "compliant+old" || rows.Compliance["/b"] != "+" || len(rows.Findings) != 0 {
		t.Errorf("%+v", rows)
	}
	report.PQReadiness = &hostreport.PQReadiness{}
	if got := (Finder{}).Rows(report, verdicts, columns{}).Findings; len(got) != 1 || got[0] != goreport.ProgramItem(report.GoPrograms[0]) {
		t.Errorf("rows for %q", got)
	}
}

// bom collects the components.
type bom struct {
	subject.CBOM
	components []subject.ApplicationComponent
	provides   []string
}

func (b *bom) AddApplication(a subject.ApplicationComponent) string {
	b.components = append(b.components, a)
	return a.Ref
}
func (b *bom) ProvidesPostQuantumTLS(ref string) { b.provides = append(b.provides, ref) }

func TestCBOM(t *testing.T) {
	report := &hostreport.Report{GoPrograms: []goreport.Program{
		{Path: `C:\x\full.exe`, GoVersion: "go1.25.1", Version: "v2", MainModule: "example.com/m", UsesTLS: true, OtherPaths: []string{"/o"},
			DefaultGODEBUG: "a=1", RunningGODEBUG: []string{"b=1"}, RunningUnchecked: goreport.UncheckedRights, CryptoModules: []string{"m v1"},
			Capabilities: []string{"can"}, Primitives: []string{"Go-TLS-ML-KEM"}, Checks: []settingreport.Check{{Name: "old", Status: allowed, Setting: "s=1"}},
			Package: &softwarereport.Package{Name: "p", Version: "1", PURL: "pkg:deb/p@1"}},
		{Path: "/usr/bin/plain", GoVersion: "go1.20"},
	}}
	b := &bom{}
	Finder{}.AddToCBOM(report, b)
	Finder{}.Provides(report, b)
	got := []string{}
	for _, c := range b.components {
		line := []string{c.Ref, c.Name, c.Version, c.PURL}
		for _, p := range c.Properties {
			line = append(line, strings.TrimPrefix(p.Name, "clavesight:")+"="+p.Value)
		}
		got = append(got, strings.Join(line, "|"))
	}
	want := []string{
		`go:C:\x\full.exe@go1.25.1|full.exe|v2|pkg:deb/p@1|path=C:\x\full.exe|go-version=go1.25.1|uses-crypto-tls=true|other-path=/o|main-module=example.com/m v2|package=p 1|` +
			`default-godebug=a=1|running-godebug=b=1|running-godebug-unchecked=the scan was not run as root or administrator|crypto-module=m v1|capability=can|primitives=Go-TLS-ML-KEM|check=old: allowed (s=1)`,
		`go:/usr/bin/plain@go1.20|plain|||path=/usr/bin/plain|go-version=go1.20|uses-crypto-tls=false`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(b.provides) != 1 || b.provides[0] != b.components[0].Ref {
		t.Errorf("post-quantum TLS from %q", b.provides)
	}
}

// The readiness part's words, for each way a program can answer.
func TestStackWords(t *testing.T) {
	for _, test := range []struct {
		version, primitive string
		running            []string
		unchecked          string
		want               string
	}{
		{"go1.25.1", "Go-TLS-ML-KEM", nil, "", "yes: offers X25519MLKEM768 by default"},
		{"go1.23.1", catalogue.GoKyberDraft, nil, "", "no: offers only the pre-standard Kyber draft"},
		{"go1.22.1", "Go-TLS-no-post-quantum", []string{"a=1", "b=1"}, "", "no: offers no post-quantum key exchange (GODEBUG a=1 or b=1 when run)"},
		{"go1.25.1", "Go-TLS-ML-KEM", nil, goreport.UncheckedContainer, "yes: offers X25519MLKEM768 by default (GODEBUG of running copies not checked: a copy in a container could not be looked at)"},
	} {
		parts := Finder{}.Stacks(&hostreport.Report{GoPrograms: []goreport.Program{{Path: "/no-tls"},
			{Path: "/a", UsesTLS: true, GoVersion: test.version, Primitives: []string{test.primitive}, RunningGODEBUG: test.running, RunningUnchecked: test.unchecked}}})
		if len(parts) != 1 || string(parts[0].PostQuantum)+": "+parts[0].Why != test.want {
			t.Errorf("%+v\nwant %s", parts, test.want)
		}
	}
	for why, want := range map[string]string{goreport.UncheckedSystem: "Clavesight does not read it on this system", goreport.UncheckedNoList: "running programs could not be listed",
		goreport.UncheckedUnread: "some running programs could not be read", "a-later-word": "a later word"} {
		if got := uncheckedText(why); got != want {
			t.Errorf("%s: %q", why, got)
		}
	}
}

// What is worked out for a program run in several ways, and its abilities.
func TestAnswers(t *testing.T) {
	g := goreport.Program{Path: "/a/b", Version: "v1", GoVersion: "go1.25.1", UsesTLS: true, BoringCrypto: true}
	MarkRunning(&g, []string{"tlsmlkem=0", "", "tls3des=1", "tlsmlkem=0"})
	if !g.RunningWithout || strings.Join(g.RunningGODEBUG, " ") != "tls3des=1 tlsmlkem=0" {
		t.Errorf("%v %q", g.RunningWithout, g.RunningGODEBUG)
	}
	report := &hostreport.Report{GoPrograms: []goreport.Program{g, {Path: "/c", GoVersion: "go1.25.1", UsesTLS: true, RunningGODEBUG: []string{"tls3des=1", "tls3des=0"}}, {Path: "/d", GoVersion: "go1.25.1", UsesTLS: true}}}
	for range 2 { // a second time changes nothing
		Finder{}.AnswerEntries(report)
	}
	got := []string{}
	for _, a := range (Finder{}).Abilities(report) {
		on := []string{}
		for _, check := range a.Checks {
			if check.Status == allowed {
				on = append(on, check.Setting)
			}
		}
		got = append(got, strings.Join([]string{a.Part, a.Item, a.Name, a.Version, strings.Join(a.Capabilities, ";"), strings.Join(a.Primitives, ";"), strings.Join(on, ";")}, "|"))
	}
	want := []string{
		goreport.PartGoProgram + "|/a/b|b|v1|BoringCrypto (FIPS 140-2 module)|Go-TLS-no-post-quantum|tls3des=1",
		goreport.PartGoProgram + "|/c|c||X25519MLKEM768 key exchange when run with GODEBUG set|Go-TLS-ML-KEM|tls3des=1",
		goreport.PartGoProgram + "|/d|d||X25519MLKEM768 key exchange by default|Go-TLS-ML-KEM|",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Copies under a program's other names count, and GODEBUG is asked for only
// of Go programs.
func TestStarted(t *testing.T) {
	report := &hostreport.Report{GoPrograms: []goreport.Program{{Path: "/a", OtherPaths: []string{"/Link"}, UsesTLS: true}, {Path: "/z", UsesTLS: true}}}
	report.Machine.Administrator = scalar.Yes
	Finder{}.MarkStarted(report, subject.StartedPrograms{System: "linux", Same: strings.ToLower, Result: &processreport.Result{Processes: []processreport.Process{
		{Program: "/LINK", Settings: map[string]string{"GODEBUG": "tlsmlkem=0"}}, {Program: "/link", EnvironmentUnread: true}, {Program: "/link"}, {Program: "/z"}}}})
	if a, z := report.GoPrograms[0].RunningUnchecked, report.GoPrograms[1].RunningUnchecked; a != goreport.UncheckedUnread || z != "" {
		t.Errorf("one copy of the first could not be read: %q, %q", a, z)
	}
	if got := report.GoPrograms[0].RunningGODEBUG; len(got) != 1 {
		t.Errorf("run under another name: %q", got)
	}
	report.GoPrograms[0].Path = "/var/lib/docker/overlay2/0123/diff/a"
	Finder{}.MarkStarted(report, subject.StartedPrograms{System: "linux", Same: strings.ToLower, Result: &processreport.Result{}})
	if got := report.GoPrograms[0].RunningUnchecked; got != "" {
		t.Errorf("in an image that no container runs: %q", got)
	}
	Finder{}.MarkStarted(report, subject.StartedPrograms{System: "freebsd", Same: strings.ToLower, Result: &processreport.Result{}})
	if got := report.GoPrograms[0].RunningUnchecked; got != goreport.UncheckedContainer {
		t.Errorf("in an image, on a system whose containers are not looked at: %q", got)
	}
	setting := Finder{}.StartSettings()[0]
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

// FIPS modes that leave ML-KEM out, as tried with real programs (abilities.go and
// catalogue.GoFIPSWithoutMLKEM).
func TestFIPS(t *testing.T) {
	const (
		redHat24 = "go1.24.6 (Red Hat 1.24.6-1.el10_0)"
		redHat26 = "go1.26.3 (Red Hat 1.26.3-4.el10)"
		redHat27 = "go1.27.5 (Red Hat 1.27.5-1.el10_3)"
	)
	for _, test := range []struct {
		name     string
		program  goreport.Program
		fipsMode scalar.Tri
		ready    bool
		why      string
	}{
		{"Red Hat's with OpenSSL", goreport.Program{GoVersion: redHat26, OpenSSL: true}, scalar.Yes, false, "Red Hat's Go built it to use OpenSSL"},
		{"the same, not in FIPS mode", goreport.Program{GoVersion: redHat26, OpenSSL: true}, scalar.No, true, "by default"},
		{"the same, not known", goreport.Program{GoVersion: redHat26, OpenSSL: true}, scalar.Unknown, true, "by default"},
		{"an older one", goreport.Program{GoVersion: redHat24, OpenSSL: true}, scalar.Yes, false, "Red Hat's Go built it to use OpenSSL"},
		{"built without cgo", goreport.Program{GoVersion: redHat26}, scalar.Yes, true, "by default"},
		{"from 1.27", goreport.Program{GoVersion: redHat27, DefaultGODEBUG: "fips140=auto"}, scalar.Yes, true, "by default"},
		{"any other Go", goreport.Program{GoVersion: "go1.24.4"}, scalar.Yes, true, "by default"},
		{"too old for ML-KEM", goreport.Program{GoVersion: "go1.22.9 (Red Hat 1.22.9-2.el9_5)", OpenSSL: true}, scalar.Yes, false, "a Go version that has no ML-KEM"},
		{"1.23's draft", goreport.Program{GoVersion: "go1.23.9 (Red Hat 1.23.9-1.el10_0)", OpenSSL: true}, scalar.Yes, false, "a Go version that has no ML-KEM"},
		{"1.24 built for FIPS", goreport.Program{GoVersion: "go1.24.4", DefaultGODEBUG: "fips140=on"}, scalar.No, false, "GODEBUG fips140=on"},
		{"and run without it", goreport.Program{GoVersion: "go1.24.4", DefaultGODEBUG: "fips140=on", RunningGODEBUG: []string{"fips140=off"}}, scalar.No, true, "when run"},
		{"1.24 run with it", goreport.Program{GoVersion: "go1.24.4", RunningGODEBUG: []string{"fips140=only"}}, scalar.No, false, "GODEBUG fips140=only"},
		{"1.24 checking itself", goreport.Program{GoVersion: "go1.24.4", RunningGODEBUG: []string{"fips140=debug"}}, scalar.No, false, "GODEBUG fips140=debug"},
		{"1.25", goreport.Program{GoVersion: "go1.25.11", DefaultGODEBUG: "fips140=on"}, scalar.No, true, "by default"},
		{"1.25, nothing else", goreport.Program{GoVersion: "go1.25.11", RunningGODEBUG: []string{"fips140=only"}}, scalar.No, false, "GODEBUG fips140=only"},
		{"1.26, nothing else", goreport.Program{GoVersion: "go1.26.4", RunningGODEBUG: []string{"fips140=only"}}, scalar.No, true, "when run"},
		{"ML-KEM off besides", goreport.Program{GoVersion: "go1.26.4", DefaultGODEBUG: "fips140=on,tlsmlkem=0"}, scalar.No, false, "built with ML-KEM switched off"},
	} {
		test.program.Path, test.program.UsesTLS = "/usr/bin/tool", true
		report := &hostreport.Report{FIPSMode: test.fipsMode, GoPrograms: []goreport.Program{test.program}}
		Finder{}.AnswerEntries(report)
		parts := Finder{}.Stacks(report)
		if len(parts) != 1 {
			t.Fatalf("%s: %+v", test.name, parts)
		}
		if ready := parts[0].PostQuantum == hostreport.ReadyYes; ready != test.ready || !strings.Contains(parts[0].Why, test.why) {
			t.Errorf("%s: %s, %q", test.name, parts[0].PostQuantum, parts[0].Why)
		}
	}
}
