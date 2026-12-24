package openssh

// This file reads the OpenSSH client's settings (ssh_config, package
// sysconfig) and works out whether its key exchange list includes a
// post-quantum one, in the same way as for the server (sshd.go). The
// client's default list is the server's: sntrup761x25519 from OpenSSH 9.0
// and mlkem768x25519 from 9.9 (first from 10.0).
//
// The OpenSSH that comes with the system is read here, and on Windows also
// Git for Windows' ssh.exe. On Windows the system's is Microsoft's build in
// System32\OpenSSH, with %ProgramData%\ssh\ssh_config; Git has its own
// etc\ssh\ssh_config. Other copies of ssh.exe (found by the disk search)
// have their own configuration and are judged by their version alone
// (libfiles/sshclients.go).

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// sshClientPlace is where one OpenSSH client keeps its settings, and where
// its program is.
type sshClientPlace struct {
	config, program string
}

// sshClientPlaces are the places looked in. FreeBSD can have two clients:
// the base system's and the openssh-portable port's.
func sshClientPlaces() []sshClientPlace {
	if runtime.GOOS == "windows" {
		system := filepath.Join(os.Getenv("SystemRoot"), "System32")
		if libfiles.Uses32BitView() {
			system = filepath.Join(os.Getenv("SystemRoot"), "Sysnative")
		}
		places := []sshClientPlace{{filepath.Join(os.Getenv("ProgramData"), "ssh", "ssh_config"),
			filepath.Join(system, "OpenSSH", "ssh.exe")}}
		// Git for Windows, installed for all users: its own ssh.exe and
		// ssh_config. (A copy installed for one user, under their profile,
		// is left to the disk search, which judges it by its version.)
		seen := map[string]bool{}
		for _, variable := range []string{"ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"} {
			folder := os.Getenv(variable)
			if folder == "" || seen[strings.ToLower(folder)] {
				continue
			}
			seen[strings.ToLower(folder)] = true
			places = append(places, sshClientPlace{filepath.Join(folder, "Git", "etc", "ssh", "ssh_config"),
				filepath.Join(folder, "Git", "usr", "bin", "ssh.exe")})
		}
		return places
	}
	return []sshClientPlace{
		{"/etc/ssh/ssh_config", "/usr/bin/ssh"},
		{"/usr/local/etc/ssh/ssh_config", "/usr/local/bin/ssh"},
	}
}

// collectClients finds each ssh program, and reads its version and
// settings. Users' own ~/.ssh/config files are deliberately not read: the
// report is about what the administrator sets, and a user can change theirs
// at any time, or override it on the command line.
func collectClients(report *hostreport.Report, root string) {
	for _, place := range sshClientPlaces() {
		version, windowsBuild, found := sysconfig.SSHDVersion(root, place.program)
		if !found {
			continue // not installed (a settings file can be left behind)
		}
		config := sysconfig.ReadSSHClientConfig(root, place.config)
		if config == nil {
			// No file: the client's defaults apply.
			config = &sysconfig.SSHClientConfig{Path: place.config, Files: []string{}}
		}
		client := opensshreport.Client{
			Software: "OpenSSH", Path: config.Path, Files: config.Files, Program: place.program, Version: version, WindowsBuild: windowsBuild,
			KexSetting: config.KexAlgorithms, KexSetIn: config.KexFile, Unreadable: config.Unreadable,
			KeyExchange: []settingreport.Algorithm{}, Overrides: []opensshreport.ClientOverride{}, UserIncludes: config.UserIncludes,
		}
		// The names the file itself allows. Those from the crypto policy
		// are already listed and classified there.
		client.KeyExchange = allowedNames(client.KexSetting, client.KexSetIn, sshreport.KeyExchangePrimitives)
		client.CiphersSetting, client.CiphersSetIn = config.Ciphers, config.CiphersFile
		client.MACsSetting, client.MACsSetIn = config.MACs, config.MACsFile
		client.Ciphers = symmetricNames(client.CiphersSetting, sshreport.CipherPrimitives)
		client.MACs = symmetricNames(client.MACsSetting, sshreport.MACPrimitives)
		for _, other := range config.HostSettings {
			client.Overrides = append(client.Overrides, opensshreport.ClientOverride{
				File: other.File, Condition: other.Condition, Value: other.Value,
			})
		}
		// The authorities the machine's known hosts files (ssh reads them all)
		// trust to sign host certificates. (Users' own known_hosts files are
		// not read, as with their ssh config.)
		for _, name := range knownHostsFiles(place.config, config.GlobalKnownHosts) {
			client.HostAuthorities = append(client.HostAuthorities, readAuthorityKeys(root, name, true)...)
		}
		if client.Unreadable != "" {
			report.Notes = append(report.Notes, "Could not read "+client.Unreadable+
				", so the SSH client's key exchange settings are not known; run as administrator (root).")
		}
		report.SSHClients = append(report.SSHClients, client)
	}
}

// knownHostsFiles gives the machine's known hosts files: those that the setting
// (GlobalKnownHostsFile) names, or else the two beside the client's settings. A name
// that starts from a user's home, or from the folder ssh is run in, is left out.
func knownHostsFiles(config, setting string) []string {
	folder := path.Dir(filepath.ToSlash(config))
	if setting == "" {
		return []string{folder + "/ssh_known_hosts", folder + "/ssh_known_hosts2"}
	}
	files := []string{}
	for _, name := range sysconfig.SSHWords(setting) {
		// Windows' own settings write its folder this way.
		name = filepath.ToSlash(strings.Replace(name, "__PROGRAMDATA__", path.Dir(folder), 1))
		if path.IsAbs(name) || filepath.IsAbs(name) {
			files = append(files, name)
		}
	}
	return files
}

// clientKexAnswer judges a KexAlgorithms value of a client's settings: the one
// for every connection, or one for some hosts only.
func clientKexAnswer(client opensshreport.Client, setting string) (answer, why string, restsOn []string) {
	if client.WindowsBuild {
		answer, why, restsOn = windowsKexAnswer(setting, client.Version)
	} else {
		answer, why, restsOn = kexAnswer(setting, client.Version)
	}
	return answer, strings.ReplaceAll(why, "sshd's", "ssh's"), restsOn
}

// overrideAnswer says in the report whether the hosts that a setting is for
// get a post-quantum key exchange.
func overrideAnswer(client opensshreport.Client, setting string) string {
	switch answer, _, _ := clientKexAnswer(client, setting); answer {
	case hostreport.ReadyYes:
		return "post-quantum key exchange offered"
	case hostreport.ReadyNo:
		return "no post-quantum key exchange"
	}
	return "not known, as ssh's version is not"
}

// clientParts gives the readiness of each OpenSSH client whose settings
// were read.
func clientParts(report *hostreport.Report) []hostreport.PQPart {
	parts := []hostreport.PQPart{}
	for _, client := range report.SSHClients {
		if client.Unreadable != "" {
			continue
		}
		part := hostreport.PQPart{Protocol: hostreport.AnswerSSH, Kind: hostreport.KindProgram, Name: "OpenSSH client", Version: client.Version, What: softwarereport.VersionText("OpenSSH client", client.Version), Path: client.Path}
		if client.WindowsBuild {
			part.Name, part.What = "Windows OpenSSH client", softwarereport.VersionText("Windows OpenSSH client", client.Version)
		}
		part.PostQuantum, part.Why, part.RestsOn = clientKexAnswer(client, client.KexSetting)
		if client.KexSetIn != "" {
			part.Why += " (set in " + client.KexSetIn + ")"
		}
		if n := len(client.Overrides); n > 0 {
			part.Why += "; " + overrideText(client.Overrides)
		}
		parts = append(parts, part)
	}
	return parts
}

// overrideText says how many settings apply to some connections or users
// only.
func overrideText(overrides []opensshreport.ClientOverride) string {
	if len(overrides) == 1 {
		return "1 other setting applies only to some hosts"
	}
	return strconv.Itoa(len(overrides)) + " other settings apply only to some hosts"
}

// JudgedByConfig says whether an ssh program is one whose settings were read
// (the client's own part gives its answer), so the version-only answer for
// the same file is left out. Windows file names are not case-sensitive, and
// a 32-bit scan sees System32 as Sysnative.
func JudgedByConfig(report *hostreport.Report, path string) bool {
	same := func(p string) string {
		return strings.ReplaceAll(strings.ToLower(strings.ReplaceAll(p, `\`, "/")), "/sysnative/", "/system32/")
	}
	for _, client := range report.SSHClients {
		if client.Program != "" && same(client.Program) == same(path) {
			return true
		}
	}
	return false
}
