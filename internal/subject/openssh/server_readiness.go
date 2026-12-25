package openssh

// Whether each OpenSSH server offers a post-quantum key exchange: from its settings
// and version, or from the crypto policy or its package if they were not read.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

// installedServer is a server's settings with its version, from its program or
// else its package.
type installedServer struct {
	server  opensshreport.Server
	version string
}

// installedServers are the servers that are there, and not only their settings.
func installedServers(report *hostreport.Report) []installedServer {
	found := []installedServer{}
	for _, server := range report.SSHServers {
		packageName := "openssh-server"
		if strings.HasPrefix(server.Path, "/usr/local/") {
			packageName = "openssh-portable"
		}
		// A settings file can be left after the server is removed, so
		// the program or its package must be there too (unless packages
		// could not be listed).
		version, installed := server.Version, server.Program != "" || report.PackageManager == ""
		for _, p := range report.Packages {
			if p.Name == packageName {
				installed = true
				if version == "" {
					version = upstreamOf(p.Version)
				}
			}
		}
		if !installed {
			continue
		}
		found = append(found, installedServer{server, version})
	}
	return found
}

// serverParts gives the readiness of each OpenSSH server whose
// settings were read. ok is false when there is nothing to go on, and the
// crypto policy or package version must be used instead.
func serverParts(report *hostreport.Report) (parts []hostreport.PQPart, ok bool) {
	for _, installed := range installedServers(report) {
		server, version := installed.server, installed.version
		if server.Unreadable != "" {
			return nil, false
		}
		part := hostreport.PQPart{Protocol: hostreport.AnswerSSH, Kind: hostreport.KindProgram, Name: "OpenSSH server", Version: version, What: softwarereport.VersionText("OpenSSH server", version), Path: server.Path}
		part.PostQuantum, part.Why, part.RestsOn = kexAnswer(server.KexSetting, version)
		if server.WindowsBuild {
			part.Name, part.What = "Windows OpenSSH server", softwarereport.VersionText("Windows OpenSSH server", version)
			part.PostQuantum, part.Why, part.RestsOn = windowsKexAnswer(server.KexSetting, version)
		}
		if server.KexSetIn != "" {
			part.Why += " (set in " + server.KexSetIn + ")"
		}
		parts = append(parts, part)
	}
	return parts, len(parts) > 0
}

// fallbackServerParts judges the OpenSSH server when its sshd_config was not
// read: as the crypto policy configures it, or else by its package's
// version. The policy's OpenSSH settings exist whether or not sshd is
// installed, so they count only when the openssh-server package is (or
// when packages could not be listed).
func fallbackServerParts(report *hostreport.Report) (parts []hostreport.PQPart) {
	switch {
	case report.CryptoPolicy != nil && len(report.CryptoPolicy.SSHServerKeyExchange) > 0 && (report.PackageManager == "" || hasPackage(report, "openssh-server")):
		part := hostreport.PQPart{Protocol: hostreport.AnswerSSH, Name: "OpenSSH server", What: "OpenSSH server (crypto policy " + report.CryptoPolicy.Name + ")"}
		allowed, why, restsOn := policyAllowsKex(report.CryptoPolicy)
		why += " (`sshd_config` not read)"
		if allowed {
			part.Ready(why)
			part.RestsOn = restsOn
		} else {
			part.NotReady(why)
		}
		parts = append(parts, part)
	default:
		for _, p := range report.Packages {
			if p.Name != "openssh-server" && p.Name != "openssh-portable" {
				continue
			}
			version := upstreamOf(p.Version)
			part := hostreport.PQPart{Protocol: hostreport.AnswerSSH, Name: "OpenSSH server", Version: version, What: "OpenSSH server " + version + " (package " + p.Name + ")"}
			if !vercmp.Readable(version) {
				part.NotKnown("`sshd_config` not read, and the package's version is not known")
			} else if vercmp.AtLeast(version, 9, 0) {
				part.Ready("post-quantum key exchange on by default from OpenSSH 9.0 (`sshd_config` not read)")
			} else {
				part.NotReady("post-quantum key exchange on by default only from OpenSSH 9.0")
			}
			parts = append(parts, part)
		}
	}
	return parts
}

// policyAllowsKex says whether the crypto policy lets the SSH server use a
// post-quantum key exchange, and says why in words. (The readiness code in
// hostscan has the same rule for TLS and libssh.)
func policyAllowsKex(policy *cryptopolicyreport.Policy) (allowed bool, why string, restsOn []string) {
	names := []string{}
	for _, a := range policy.SSHServerKeyExchange {
		if catalogue.HasKEM(a.Primitives) {
			names = append(names, a.Name)
		}
	}
	if len(names) == 0 {
		return false, "the crypto policy " + policy.Name + " allows no post-quantum SSH key exchange", nil
	}
	return true, "the crypto policy " + policy.Name + " allows " + strings.Join(names, ", "), postQuantumOf(names)
}

// upstreamOf is the upstream version of a package's version: "1:9.9p1-3"
// becomes "9.9".
func upstreamOf(version string) string {
	if _, after, found := strings.Cut(version, ":"); found {
		version = after
	}
	end := 0
	for end < len(version) && (version[end] == '.' || (version[end] >= '0' && version[end] <= '9')) {
		end++
	}
	return strings.TrimSuffix(version[:end], ".")
}

// hasPackage says whether a package of that name is installed.
func hasPackage(report *hostreport.Report, name string) bool {
	for _, p := range report.Packages {
		if p.Name == name {
			return true
		}
	}
	return false
}
