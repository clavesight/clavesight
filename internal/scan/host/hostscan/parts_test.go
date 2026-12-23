package hostscan

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/diskreport"
	"github.com/clavesight/clavesight/internal/data/report/goreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/vpnreport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/packages"
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/subject"
)

// TestIncompleteParts changes one thing at a time in a complete scan. Each
// must be said, as a scan that missed something and claims to be complete
// could hide a program that is not ready.
func TestIncompleteParts(t *testing.T) {
	probed := func(service servicereport.Service) func(*hostreport.Report) {
		return func(r *hostreport.Report) {
			r.ServiceCheck = &servicereport.Check{Services: []servicereport.Service{service}}
		}
	}
	cut := &tlsreport.Report{Incomplete: []string{"stopped"}}
	for _, test := range []struct {
		name   string
		change func(*hostreport.Report)
		want   string
	}{
		{"nothing", func(*hostreport.Report) {}, ""},
		{"all read", func(r *hostreport.Report) { r.DiskSearch = &hostreport.DiskSearch{} }, ""},
		{"a folder", func(r *hostreport.Report) { r.DiskSearch = &hostreport.DiskSearch{FoldersNotRead: 1} }, coverage.FoldersNotRead},
		{"an archive", func(r *hostreport.Report) { r.DiskSearch = &hostreport.DiskSearch{ArchivesNotRead: 1} }, coverage.FoldersNotRead},
		{"no programs", func(r *hostreport.Report) { r.Running = nil }, coverage.ProgramsNotSeen},
		{"some programs", func(r *hostreport.Report) { r.Running.Complete = false }, coverage.ProgramsNotSeen},
		{"a service read in full", probed(servicereport.Service{TLS: &tlsreport.Report{}}), ""},
		{"a service", probed(servicereport.Service{TLS: cut}), coverage.ServiceCheckIncomplete},
		{"a site", probed(servicereport.Service{TLS: &tlsreport.Report{}, Sites: []servicereport.SiteResult{{TLS: cut}}}), coverage.ServiceCheckIncomplete},
		{"VPN settings read", func(r *hostreport.Report) { r.VPN = &vpnreport.Settings{} }, ""},
		{"VPN settings", func(r *hostreport.Report) { r.VPN = &vpnreport.Settings{NotRead: []string{"/etc/ipsec.conf"}} }, coverage.SettingsNotRead},
		{"SSH settings read", func(r *hostreport.Report) {
			r.SSHServers = []opensshreport.Server{{AuthorizedKeys: &opensshreport.AuthorizedKeys{}}}
			r.SSHClients = []opensshreport.Client{{}}
		}, ""},
		{"the first SSH server", func(r *hostreport.Report) { r.SSHServers = []opensshreport.Server{{Unreadable: "/x"}, {}} }, coverage.SettingsNotRead},
		{"host keys", func(r *hostreport.Report) { r.SSHServers = []opensshreport.Server{{HostKeysUnreadable: "/x"}} }, coverage.SettingsNotRead},
		{"authorized keys", func(r *hostreport.Report) {
			r.SSHServers = []opensshreport.Server{{AuthorizedKeys: &opensshreport.AuthorizedKeys{NotRead: 1}}}
		}, coverage.SettingsNotRead},
		{"the first SSH client", func(r *hostreport.Report) { r.SSHClients = []opensshreport.Client{{Unreadable: "/x"}, {}} }, coverage.SettingsNotRead},
		{"disks read", func(r *hostreport.Report) { r.DiskEncryption = &diskreport.Encryption{} }, ""},
		{"disks not looked at", func(r *hostreport.Report) { r.DiskEncryption = &diskreport.Encryption{NotChecked: "why"} }, coverage.DisksNotRead},
		{"a disk", func(r *hostreport.Report) { r.DiskEncryption = &diskreport.Encryption{DisksNotReadable: 1} }, coverage.DisksNotRead},
	} {
		report := &hostreport.Report{Machine: hostreport.Machine{Administrator: scalar.Yes}, Running: &hostreport.RunningPrograms{Complete: true}}
		test.change(report)
		got := hostCoverage(report, Options{})
		if strings.Join(got.Incomplete, " ") != test.want || got.Complete != (test.want == "") {
			t.Errorf("%s: %q, complete %v", test.name, got.Incomplete, got.Complete)
		}
	}
	got := hostCoverage(&hostreport.Report{}, Options{SearchPaths: []string{"/srv"}, IncludeCaches: true})
	if !slices.Contains(got.NotLookedAt, "containers") || !slices.Contains(got.NotLookedAt, "running") || !slices.Contains(got.NotLookedAt, "disk_encryption") ||
		!slices.Contains(got.NotLookedAt, "secure_boot") || !got.Options.IncludeCaches {
		t.Errorf("a search of one folder: %+v", got)
	}
}

// TestUsageMerges: the files of one folder have their users put together,
// each program with its own ports.
func TestUsageMerges(t *testing.T) {
	report := &hostreport.Report{Machine: hostreport.Machine{Administrator: scalar.Yes}}
	java := filepath.FromSlash("/opt/java")
	recordUse(report, []watchedFile{{java, true}, {java, true}, {filepath.FromSlash("/opt/unused"), false}}, running.Result{Hidden: 2, Processes: []running.Process{
		{Program: filepath.Join(java, "bin", "java"), Ports: []int{8080}, UDPPorts: []int{53}},
		{Program: filepath.FromSlash("/usr/bin/app"), Files: []string{filepath.Join(java, "lib", "libjvm.so")}, Ports: []int{9090}},
		{Program: filepath.FromSlash("/usr/bin/other"), Files: []string{filepath.FromSlash("/opt/java-other/x"), java + "2"}},
	}})
	files := report.ReadinessFacts.Files
	if len(files) != 1 || !reflect.DeepEqual(files[0].Programs, []string{"app", "java"}) || !reflect.DeepEqual(files[0].Ports, []int{8080, 9090}) ||
		!reflect.DeepEqual(files[0].UDPPorts, []int{53}) || len(files[0].ProgramPorts) != 2 {
		t.Errorf("got %+v", files)
	}
	if report.Running.Complete || report.Running.Seen != 3 {
		t.Errorf("running: %+v", report.Running)
	}
}

// TestSettingsUnreadNote: missed settings are said once, with the reason, and
// only if there was something to miss.
func TestSettingsUnreadNote(t *testing.T) {
	what := []string{"OPENSSL_CONF", "GODEBUG"}
	unread := &running.Result{Processes: []running.Process{{}, {EnvironmentUnread: true}}}
	for _, test := range []struct {
		name          string
		administrator scalar.Tri
		result        *running.Result
		what          []string
		want          string
	}{
		{"all read", scalar.Yes, &running.Result{Processes: []running.Process{{}}}, what, ""},
		{"programs not listed", scalar.No, nil, what, ""},
		{"nothing to miss", scalar.No, unread, nil, ""},
		{"not root", scalar.No, &running.Result{}, what, "not run as root"},
		{"hidden", scalar.Yes, &running.Result{Hidden: 1}, what, "some running programs"},
		{"one unread", scalar.Yes, unread, what, "some running programs"},
	} {
		report := &hostreport.Report{Machine: hostreport.Machine{Administrator: test.administrator}}
		noteSettingsUnread(report, test.result, test.what)
		if got := strings.Join(report.Notes, "\n"); !strings.Contains(got, test.want) || (got == "") != (test.want == "") ||
			got != "" && !strings.Contains(got, "(OPENSSL_CONF, GODEBUG)") {
			t.Errorf("%s: %q", test.name, got)
		}
	}
}

// TestDiskSearchNotes: a folder to skip that is not there, and folders that
// could not be read, are said.
func TestDiskSearchNotes(t *testing.T) {
	folder := t.TempDir()
	here := filepath.Join(folder, "here")
	if err := os.Mkdir(here, 0o755); err != nil {
		t.Fatal(err)
	}
	report := &hostreport.Report{}
	missing := filepath.Join(folder, "missing")
	collectDisk(report, subject.NewWorkspace(), "", []string{folder}, []string{here, missing}, true, false, noProgress{})
	if len(report.Notes) != 1 || !strings.Contains(report.Notes[0], missing+" does not exist") {
		t.Errorf("notes: %q", report.Notes)
	}
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return // every folder can be read
	}
	if err := os.Chmod(here, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(here, 0o755)
	report = &hostreport.Report{}
	collectDisk(report, subject.NewWorkspace(), "", []string{folder}, nil, true, false, noProgress{})
	if report.DiskSearch.FoldersNotRead != 1 || len(report.Notes) != 1 || !strings.Contains(report.Notes[0], "could not read some folders") {
		t.Errorf("%+v, notes %q", report.DiskSearch, report.Notes)
	}
}

// fakeManager is a package manager that knows a few files.
type fakeManager struct {
	packages.Manager
	owners map[string]packages.Package
}

func (m fakeManager) Owner(path string) (packages.Package, bool, error) {
	if path == "/broken" {
		return packages.Package{Name: "x"}, true, errors.New("broken")
	}
	owner, found := m.owners[path]
	return owner, found, nil
}

type fakeBase struct{ fakeManager }

func (fakeBase) BaseSystemNote(path string) string { return "base: " + path }

// TestOwnerLookup: an answer that came with an error is no answer.
func TestOwnerLookup(t *testing.T) {
	manager := fakeManager{owners: map[string]packages.Package{"/lib/a": {Manager: "rpm", Name: "openssl-libs", Version: "3.5"}}}
	lookup := &ownerLookup{manager: manager}
	if owner, found, err := lookup.Owner("/lib/a"); !found || err != nil || owner.Name != "openssl-libs" || owner.Package == nil || owner.Package.Name != "openssl-libs" {
		t.Errorf("known: %+v %v %v", owner, found, err)
	}
	if owner, found, _ := lookup.Owner("/lib/b"); found || owner.Package != nil {
		t.Errorf("unknown: %+v", owner)
	}
	if owner, _, err := lookup.Owner("/broken"); err == nil || owner.Package != nil {
		t.Errorf("an error: %+v %v", owner, err)
	}
	if got := lookup.BaseSystemNote("/x") + "|" + (&ownerLookup{manager: fakeBase{manager}}).BaseSystemNote("/x"); got != "|base: /x" {
		t.Errorf("base system: %q", got)
	}
}

// TestNotMerged: names in containers stay apart, as do two finds that differ,
// and a name a package owns is the one shown.
func TestNotMerged(t *testing.T) {
	folder := t.TempDir()
	first, second := filepath.Join(folder, "a"), filepath.Join(folder, "b")
	if err := os.WriteFile(first, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(first, second); err != nil {
		t.Skip("no hard links here:", err)
	}
	library := func(path, version string) softwarereport.Library {
		return softwarereport.Library{Name: "OpenSSL", Path: path, UpstreamVersion: version, FoundBy: "disk search", TLSUnused: true}
	}
	shown := func(libraries ...softwarereport.Library) string {
		report := &hostreport.Report{Libraries: libraries}
		mergeNames(report, "/")
		text := []string{}
		for _, l := range report.Libraries {
			text = append(text, fmt.Sprintf("%s%d%v", filepath.Base(l.Path), len(l.OtherPaths), l.TLSUnused))
		}
		return strings.Join(text, " ")
	}
	owned, used, described, usual := library(second, "3"), library(second, "3"), library(second, "3"), library(second, "3")
	owned.Package, used.TLSUnused, described.Description, usual.FoundBy = &softwarereport.Package{Name: "p"}, false, "other", "library folder"
	for _, test := range []struct {
		name  string
		other softwarereport.Library
		want  string
	}{
		{"the same", library(second, "3"), "a1true"}, {"owned by a package", owned, "b1true"}, {"used under one name", used, "a1false"},
		{"another version", library(second, "4"), "a0true b0true"}, {"another description", described, "a0true b0true"},
		{"found in the usual place", usual, "a0true b0true"}, {"gone", library(filepath.Join(folder, "c"), "3"), "a0true c0true"},
	} {
		if got := shown(library(first, "3"), test.other); got != test.want {
			t.Errorf("%s: %q, want %q", test.name, got, test.want)
		}
	}
}

// TestNoContainersMounted: with none mounted the report stays as it is.
func TestNoContainersMounted(t *testing.T) {
	report := &hostreport.Report{DiskSearch: &hostreport.DiskSearch{Started: []string{"/srv"}}}
	renameMounted(report, []containers.Mounted{})
	if !slices.Equal(report.DiskSearch.Started, []string{"/srv"}) {
		t.Errorf("started: %q", report.DiskSearch.Started)
	}
}

func (fakeManager) Name() string { return "fake" }

// batching is a package manager that can be asked about many files together.
type batching struct {
	fakeManager
	asked *[]string
}

func (b batching) Prefetch(paths []string) { *b.asked = append(*b.asked, paths...) }

// TestRecordPackages: each find gets its package, and the list has only the
// cryptography packages that own none of them, in order.
func TestRecordPackages(t *testing.T) {
	library := softwarereport.Library{Name: "OpenSSL", Path: "/lib/a"}
	report := &hostreport.Report{Libraries: []softwarereport.Library{library}, GoPrograms: []goreport.Program{{Path: "/usr/bin/tool"}, {Path: "/broken"}, {Path: "/home/own"}}}
	named := func(name string) packages.Package { return packages.Package{Manager: "rpm", Name: name, Version: "1"} }
	asked := []string{}
	manager := batching{fakeManager{owners: map[string]packages.Package{"/lib/a": named("openssl-libs"), "/usr/bin/tool": named("tool")}}, &asked}
	recordPackages(report, manager, []packages.Package{named("openssl-libs"), named("nss"), named("gnutls"), named("bash")})
	if report.PackageManager != "fake" || report.Libraries[0].Package == nil || report.Libraries[0].Package.Name != "openssl-libs" {
		t.Errorf("%q, library %+v", report.PackageManager, report.Libraries[0])
	}
	if p := report.GoPrograms; p[0].Package == nil || p[0].Package.Name != "tool" || p[1].Package != nil || p[2].Package != nil {
		t.Errorf("programs: %+v", p)
	}
	if !slices.Contains(asked, "/usr/bin/tool") || !slices.Contains(asked, "/home/own") {
		t.Errorf("asked together: %q", asked)
	}
	listed := []string{}
	for _, p := range report.Packages {
		listed = append(listed, p.Name)
	}
	if !slices.Equal(listed, []string{"gnutls", "nss"}) {
		t.Errorf("listed: %q", listed)
	}
}

// TestDescribeMachine: the name given on the command line, or else the
// machine's own, and only addresses that other machines could use.
func TestDescribeMachine(t *testing.T) {
	report := &hostreport.Report{}
	own, err := os.Hostname()
	if err != nil {
		t.Skip(err)
	}
	machine := describeMachine(Options{MachineID: "id", MachineIDSource: "from"}, report)
	if machine.HostName != own || machine.OS != runtime.GOOS || machine.OSName == "" || machine.MachineID != "id" || machine.MachineIDSource != "from" || len(report.Problems) != 0 {
		t.Errorf("%+v, problems %q", machine, report.Problems)
	}
	if got := describeMachine(Options{MachineName: "given"}, report).HostName; got != "given" {
		t.Errorf("name given: %q", got)
	}
	if !slices.IsSorted(machine.Addresses) || !slices.IsSorted(machine.InternalAddresses) {
		t.Errorf("not in order: %q, %q", machine.Addresses, machine.InternalAddresses)
	}
	for _, address := range machine.Addresses {
		if ip := net.ParseIP(address); ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			t.Errorf("address %q", address)
		}
	}
	for _, address := range machine.InternalAddresses {
		if !slices.Contains(machine.Addresses, address) {
			t.Errorf("%s is internal and not listed", address)
		}
	}
}

// TestSharedPorts: when a file's names become one, what listens on what stays
// known, also from a result of an earlier version, which has the ports only.
func TestSharedPorts(t *testing.T) {
	report := &hostreport.Report{ReadinessFacts: &hostreport.ReadinessFacts{Files: []hostreport.FileUse{
		{Path: "/a", Programs: []string{"web"}, Ports: []int{443}, ProgramPorts: []hostreport.ProgramPorts{{Program: "web", Ports: []int{443}}}},
		{Path: "/b", Programs: []string{"vpn"}, UDPPorts: []int{500}},
		{Path: "/c", Programs: []string{"other"}},
	}}}
	shareUse(report, "/a", []string{"/b"})
	files := report.ReadinessFacts.Files
	if len(files) != 3 || files[0].Path != "/b" || files[1].Path != "/c" {
		t.Fatalf("files: %+v", files)
	}
	kept := files[2]
	if kept.Path != "/a" || !slices.Equal(kept.Programs, []string{"vpn", "web"}) || !slices.Equal(kept.Ports, []int{443}) ||
		!slices.Equal(kept.UDPPorts, []int{500}) || len(kept.ProgramPorts) != 1 || kept.ProgramPorts[0].Program != "web" {
		t.Errorf("kept: %+v", kept)
	}
	shareUse(report, "/unused", []string{"/unseen"})
	if len(report.ReadinessFacts.Files) != 3 {
		t.Errorf("a file nobody uses was added: %+v", report.ReadinessFacts.Files)
	}
}

// TestOwnProgramIsLeftOut: Clavesight does not list itself, and a finder's
// count of what it could not read is kept.
func TestOwnProgramIsLeftOut(t *testing.T) {
	program, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	seen := []string{}
	before := subjects
	defer func() { subjects = before }()
	subjects = subject.Set{Finders: []subject.Finder{faultyFinder{seen: &seen}}}
	d := newDiskVisitor(&hostreport.Report{}, subject.NewWorkspace(), "")
	entries, err := os.ReadDir(filepath.Dir(program))
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	more, _ := os.ReadDir(filepath.Dir(other))
	for _, entry := range entries {
		if entry.Name() == filepath.Base(program) {
			d.visit(program, entry)
		}
	}
	d.visit(other, more[0])
	if !slices.Equal(seen, []string{"other"}) {
		t.Errorf("read: %q", seen)
	}
	d.Unreadable()
	if d.archivesNotRead != 1 {
		t.Errorf("not read: %d", d.archivesNotRead)
	}
}
