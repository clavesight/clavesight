package hostscan

// What running programs were started with that overrides the files read
// (running/runtime.go), applied to the report. Go's GODEBUG is in inuse.go.

import (
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/subject/java"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

// programName is what a running program is called.
func programName(process running.Process) string {
	if process.JavaName != "" {
		return process.JavaName
	}
	return filepath.Base(process.Program)
}

// markJavaSettings gives each Java installation the settings the programs on
// it were started with.
func markJavaSettings(report *hostreport.Report, processes []running.Process, same func(string) string) {
	runs := map[string][]java.RunSettings{}
	for _, process := range processes {
		if process.JavaNamedGroups == "" && process.JavaSecurityFile == "" {
			continue
		}
		installation := installationOf(same(process.Program), report.Java, same)
		runs[installation] = append(runs[installation], java.RunSettings{Program: programName(process),
			NamedGroups: process.JavaNamedGroups, SecurityFile: process.JavaSecurityFile, SecurityReplaces: process.JavaSecurityReplaces})
	}
	for i := range report.Java {
		java.ApplyRunning(&report.Java[i], runs[report.Java[i].Path], report.FIPSMode.IsYes())
	}
}

// readRunningConfigs reads each file the running programs' OPENSSL_CONF
// names.
func readRunningConfigs(report *hostreport.Report, processes []running.Process) {
	users := map[string][]string{}
	for _, process := range processes {
		if path := process.OpenSSLConf; path != "" && !slices.Contains(users[path], programName(process)) {
			users[path] = append(users[path], programName(process))
		}
	}
	paths := []string{}
	for path := range users {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		found := hostreport.RunningOpenSSLConfig{Path: path, Programs: users[path], Settings: []string{}}
		sort.Strings(found.Programs)
		// A name that is not full is not read: the folder is not known.
		if filepath.IsAbs(path) {
			if config, err := sysconfig.ReadNamedOpenSSLConfig(path); err == nil && config != nil {
				found.Read, found.UsesCryptoPolicy, found.Settings = true, config.UsesCryptoPolicy, config.Settings
				found.Restriction = restriction(config.Defaults)
			}
		}
		report.RunningOpenSSLConfigs = append(report.RunningOpenSSLConfigs, found)
	}
}

// restriction says why the settings OpenSSL applies to every connection rule
// out post-quantum key exchange, "" if they do not.
func restriction(defaults map[string]string) string {
	for _, name := range []string{"Groups", "Curves"} {
		if value := defaults[name]; value != "" && !strings.Contains(value, "$") && !servicesettings.AllowsMLKEM(value) {
			return "`" + name + " = " + value + "` allows no ML-KEM group"
		}
	}
	for _, name := range []string{"MaxProtocol", "TLS.MaxProtocol"} {
		switch value := defaults[name]; strings.ToLower(value) {
		case "sslv3", "tlsv1", "tlsv1.1", "tlsv1.2":
			return "`" + name + " = " + value + "` switches TLS 1.3 off, which post-quantum key exchange needs"
		}
	}
	return ""
}

// noteSettingsUnread says, once, that some programs' settings may have been
// missed.
func noteSettingsUnread(report *hostreport.Report, result *running.Result) {
	if len(report.Java) == 0 && len(report.OpenSSLConfigs) == 0 {
		return
	}
	why := ""
	switch {
	case !report.Machine.Administrator.IsYes():
		why = "the scan was not run as root or administrator"
	case result.Hidden > 0 || slices.ContainsFunc(result.Processes, func(p running.Process) bool { return p.EnvironmentUnread }):
		why = "some running programs could not be read"
	default:
		return
	}
	report.Notes = append(report.Notes, "Settings that running programs were started with (`OPENSSL_CONF`, Java options) may have been missed, because "+why+".")
}
