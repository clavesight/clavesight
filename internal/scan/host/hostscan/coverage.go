package hostscan

import (
	"runtime"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// hostCoverage gathers how much a host scan covered, once the report holds
// all it found.
func hostCoverage(report *hostreport.Report, options Options) *coverage.Host {
	c := &coverage.Host{Incomplete: []string{}, NotLookedAt: []string{}, Options: coverage.HostOptions{
		ProbeServices: options.ProbeServices,
		IncludeCaches: options.IncludeCaches,
	}}
	incomplete := func(when bool, word string) {
		if when {
			c.Incomplete = coverage.Add(c.Incomplete, word)
		}
	}
	notLookedAt := func(when bool, part string) {
		if when {
			c.NotLookedAt = append(c.NotLookedAt, part)
		}
	}
	administrator := !report.Machine.Administrator.IsNo()

	incomplete(!administrator, coverage.NotAdministrator)
	if d := report.DiskSearch; d != nil {
		incomplete(d.FoldersNotRead > 0 || d.ArchivesNotRead > 0, coverage.FoldersNotRead)
	}
	incomplete(report.Running == nil || !report.Running.Complete, coverage.ProgramsNotSeen)
	settings := report.VPN != nil && len(report.VPN.NotRead) > 0
	for _, server := range report.SSHServers {
		settings = settings || server.Unreadable != "" || server.HostKeysUnreadable != "" ||
			server.AuthorizedKeys != nil && server.AuthorizedKeys.NotRead > 0
	}
	for _, client := range report.SSHClients {
		settings = settings || client.Unreadable != ""
	}
	incomplete(settings, coverage.SettingsNotRead)
	if d := report.DiskEncryption; d != nil {
		incomplete(d.NotChecked != "" || d.DisksNotReadable > 0, coverage.DisksNotRead)
	}
	incomplete(options.ProbeServices && report.ServiceCheck == nil, coverage.ServiceCheckFailed)
	if report.ServiceCheck != nil {
		for _, service := range report.ServiceCheck.Services {
			incomplete(service.TLS != nil && len(service.TLS.Incomplete) > 0, coverage.ServiceCheckIncomplete)
			for _, site := range service.Sites {
				incomplete(site.TLS != nil && len(site.TLS.Incomplete) > 0, coverage.ServiceCheckIncomplete)
			}
		}
	}
	incomplete(len(report.Problems) > 0, coverage.Problems)
	c.Complete = len(c.Incomplete) == 0

	// Parts not looked at: not asked for, or not on this system. A part
	// that only exists on another system (SChannel on Linux) is not listed.
	notLookedAt(!options.ProbeServices, "service_check")
	notLookedAt(report.Running == nil, "running")
	notLookedAt(runtime.GOOS != "linux" || !administrator || len(options.SearchPaths) > 0, "containers")
	notLookedAt(runtime.GOOS == "darwin", "libraries")
	notLookedAt(runtime.GOOS == "windows", "vpn")
	notLookedAt(runtime.GOOS == "windows", "service_settings")
	notLookedAt(report.DiskEncryption == nil, "disk_encryption")
	notLookedAt(report.SecureBoot == nil, "secure_boot")
	notLookedAt(runtime.GOOS != "linux", "kernel_keys")
	return c
}
