package hostscan

import (
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
	"github.com/clavesight/clavesight/internal/subject/truststore"
	"net"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/scan/host/tpm"
)

// Options are the settings for one scan of this machine.
type Options struct {
	// root is the folder the system's files are read from: "/" normally.
	// Only the tests change it, to a folder of sample files.
	root string

	// Policy classifies what the scan finds. If nil, the built-in policy
	// is used.
	Policy *policy.Policy

	// MachineName, if not empty, replaces the machine's host name (the
	// -machine option). MachineID and MachineIDSource are the machine's
	// identity as worked out by results.ThisMachine, so the report and
	// the results file agree.
	MachineName     string
	MachineID       string
	MachineIDSource string

	// The disk search walks the machine for bundled libraries, Go
	// programs, Java installations and libraries inside Java archives.
	// SearchPaths (-search-path), if given, are the only folders searched;
	// SkipPaths (-skip-path) are left out.
	SearchPaths []string
	SkipPaths   []string

	// IncludeCaches (-include-caches) searches caches too, which the disk
	// search otherwise leaves out (disksearch/cache.go).
	IncludeCaches bool
}

// Scan scans the machine it runs on. It always returns a report: anything
// that cannot be read is listed in the report's problems.
func Scan(options Options) *hostreport.Report {
	started := time.Now()
	if options.Policy == nil {
		options.Policy = policy.Default()
	}

	// On Windows the root stays empty: file paths there start with a
	// drive ("C:\..."), and filepath.Join("", path) keeps them whole,
	// where joining them to "/" would spoil them.
	if options.root == "" && runtime.GOOS != "windows" {
		options.root = "/"
	}

	report := &hostreport.Report{
		Mode:           "host",
		ScanStarted:    started.UTC(),
		Libraries:      []hostreport.Library{},
		Packages:       []hostreport.Package{},
		OpenSSLConfigs: []hostreport.OpenSSLConfig{},
		SSHServers:     []hostreport.SSHServer{},
		SSHClients:     []hostreport.SSHClient{},
		TrustStores:    []hostreport.TrustStore{},
		RefusedCAs:     []hostreport.RefusedCAs{},
		Java:           []hostreport.Java{},
		GoPrograms:     []hostreport.GoProgram{},
		DotNetPrograms: []hostreport.DotNetProgram{},
		JavaLibraries:  []hostreport.JavaLibrary{},
		Notes:          []string{},
		Problems:       []string{},
	}

	report.Machine = describeMachine(options, report)
	if report.Machine.Administrator == "no" {
		report.Notes = append(report.Notes,
			"Not run as administrator (root): some files may not be readable, so the results may be incomplete.")
	}

	// The parts, in order (collect.go), then the policy's verdicts
	// (policy.JudgeHost).
	// What one part finds for a later part to read (collection.go).
	found := newCollection()
	collectFIPS(report, options.root)
	// The finders that look in the usual places (the libraries, with their
	// OpenSSL configuration).
	for _, finder := range list.Finders() {
		if collecting, ok := finder.(subject.Collecting); ok {
			collecting.Collect(report, options.root)
		}
	}
	// The subjects that are collected early (subject.Prior).
	for _, s := range list.Hosts() {
		if _, prior := s.(subject.Prior); prior {
			s.Collect(report, options.root, found)
		}
	}
	collectJava(report, options.root)
	// Stopped Incus containers on ZFS are mounted for the disk search
	// (containers.go), on a whole-machine scan of the real machine.
	starts, mounted, release := options.SearchPaths, []containers.Mounted(nil), func() {}
	if options.root == "/" && len(starts) == 0 {
		starts, mounted, release = mountContainers(report)
	}
	defer func() { release() }()                                                               // also if the scan fails part-way
	collectDisk(report, found, options.root, starts, options.SkipPaths, options.IncludeCaches) // disksearch.go
	report.DiskSearch.WholeDisk = len(options.SearchPaths) == 0
	// The trust stores (truststore.go), after the Java installations
	// (also those the disk search found), whose own lists are among them;
	// a root is expired if it was when the scan started.
	// The subjects collected right after it (the trust stores).
	for _, s := range list.Hosts() {
		if _, after := s.(subject.AfterSearch); after {
			s.Collect(report, options.root, found)
		}
	}
	trusted := truststore.Pool(found)
	collectCertificates(report, found, options.root, trusted, started)     // certificates.go
	collectCertificateFiles(report, found, options.root, trusted, started) // diskcerts.go: needs both
	collectStoreCertificates(report, trusted, started)                     // storecerts.go: Windows only
	collectPackages(report)
	// The subjects collect their own facts (the VPN settings need the FIPS
	// mode and Libreswan's package, so they come after those).
	for _, s := range list.Hosts() {
		_, prior := s.(subject.Prior)
		_, after := s.(subject.AfterSearch)
		if !prior && !after {
			s.Collect(report, options.root, found)
		}
	}
	// The security chip, only on the real machine.
	if options.root == "/" || options.root == "" {
		report.TPM = tpm.Read(options.root)
	}
	// What is running (inuse.go). Not when the tests scan sample files.
	var processes *running.Result
	if options.root == "/" || options.root == "" {
		processes = collectRunning(report)
	}
	markServiceUse(report, found.serviceSigns, found.containerRuns, processes) // certificates.go: whether each certificate's service runs
	report.ReadinessFacts = &hostreport.ReadinessFacts{Files: []hostreport.FileUse{}}
	if processes != nil {
		recordUse(report, watchedFiles(report), *processes) // inuse.go
	}
	renameMounted(report, mounted) // containers.go: before naming
	release()
	release = func() {}
	nameContainers(report, options.root) // containers.go
	report.PQReadiness = Assess(report)  // readiness.go: after all the facts
	report.Verdicts = options.Policy.JudgeHost(report)

	report.ScanDurationSeconds = time.Since(started).Seconds()
	return report
}

// describeMachine collects the machine's name, operating system and
// addresses. Anything it cannot find is added to the report's problems.
func describeMachine(options Options, report *hostreport.Report) hostreport.Machine {
	machine := hostreport.Machine{
		HostName:        options.MachineName,
		MachineID:       options.MachineID,
		MachineIDSource: options.MachineIDSource,
		OS:              runtime.GOOS,
		Architecture:    runtime.GOARCH,
		Addresses:       []string{},
		Administrator:   administrator(),
	}
	if machine.HostName == "" {
		name, err := os.Hostname()
		if err != nil {
			report.Problems = append(report.Problems, "could not read the host name: "+err.Error())
		}
		machine.HostName = name
	}

	// The operating system's name and version (osinfo_*.go).
	info, err := operatingSystem()
	if err != nil {
		report.Problems = append(report.Problems, "could not read the operating system's name and version: "+err.Error())
	}
	machine.OSName, machine.OSID, machine.OSVersion = info.name, info.id, info.version
	if machine.OSName == "" {
		machine.OSName = runtime.GOOS
	}

	addresses, internal, err := ownAddresses()
	if err != nil {
		report.Problems = append(report.Problems, "could not list the network addresses: "+err.Error())
	}
	machine.Addresses, machine.InternalAddresses = addresses, internal
	return machine
}

// osInfo is what operatingSystem finds out.
type osInfo struct {
	name    string // full name, for example "Red Hat Enterprise Linux 9.9 (Plow)"
	id      string // short identity, for example "rhel"
	version string // version, for example "9.9"
}

// ownAddresses lists the machine's IP addresses, leaving out loopback
// (127.0.0.1, ::1) and link-local ones (169.254.x.x, fe80::), which other
// machines cannot use to reach it. internal lists those on networks inside
// the machine (bridges.go). The lists are sorted, so reports of the same
// machine can be compared.
func ownAddresses() (addresses, internal []string, err error) {
	addresses, internal = []string{}, []string{}
	interfaces, err := net.Interfaces()
	if err != nil {
		return addresses, internal, err
	}
	for _, card := range interfaces {
		all, err := card.Addrs()
		if err != nil {
			return addresses, internal, err
		}
		inside := isInternal(card.Name)
		for _, address := range all {
			network, isIP := address.(*net.IPNet)
			if !isIP {
				continue
			}
			ip := network.IP
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				continue
			}
			addresses = append(addresses, ip.String())
			if inside {
				internal = append(internal, ip.String())
			}
		}
	}
	sort.Strings(addresses)
	sort.Strings(internal)
	return addresses, internal, nil
}

// parseOSRelease reads the os-release file format used by Linux and
// FreeBSD: lines of KEY=value, with the value optionally in quotes, for
// example:
//
//	NAME="Red Hat Enterprise Linux"
//	VERSION_ID="9.9"
//	ID="rhel"
//	PRETTY_NAME="Red Hat Enterprise Linux 9.9 (Plow)"
func parseOSRelease(text string) osInfo {
	values := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found || strings.HasPrefix(key, "#") {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		values[key] = value
	}
	info := osInfo{name: values["PRETTY_NAME"], id: values["ID"], version: values["VERSION_ID"]}
	if info.name == "" {
		info.name = strings.TrimSpace(values["NAME"] + " " + values["VERSION"])
	}
	return info
}
