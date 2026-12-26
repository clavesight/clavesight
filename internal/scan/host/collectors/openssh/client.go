package openssh

// This file reads the OpenSSH client's settings (ssh_config, package sysconfig).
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
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// sshClientPlace is where one OpenSSH client keeps its settings, and where
// its program is.
type sshClientPlace struct {
	config, program string
	vendor          string // as sshdPlace has it
}

// sshClientPlaces are the places looked in. FreeBSD can have two clients:
// the base system's and the openssh-portable port's.
func sshClientPlaces() []sshClientPlace {
	if runtime.GOOS == "windows" {
		system := filepath.Join(os.Getenv("SystemRoot"), "System32")
		if libfiles.Uses32BitView() {
			system = filepath.Join(os.Getenv("SystemRoot"), "Sysnative")
		}
		places := []sshClientPlace{{config: filepath.Join(os.Getenv("ProgramData"), "ssh", "ssh_config"),
			program: filepath.Join(system, "OpenSSH", "ssh.exe")}}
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
			places = append(places, sshClientPlace{config: filepath.Join(folder, "Git", "etc", "ssh", "ssh_config"),
				program: filepath.Join(folder, "Git", "usr", "bin", "ssh.exe")})
		}
		return places
	}
	return []sshClientPlace{
		{config: "/etc/ssh/ssh_config", program: "/usr/bin/ssh", vendor: vendorFolder + "/ssh_config"},
		{config: "/usr/local/etc/ssh/ssh_config", program: "/usr/local/bin/ssh"},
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
		config := sysconfig.ReadSSHClientConfig(root, settingsFile(place.config, place.vendor, place.program,
			func(name string) string { return filepath.Join(root, name) }))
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
		client.Ciphers = opensshreport.ListedNames(client.CiphersSetting, sshreport.CipherPrimitives)
		client.MACs = opensshreport.ListedNames(client.MACsSetting, sshreport.MACPrimitives)
		client.SignatureSettings = signatureSettings(config.Signatures)
		for _, other := range config.HostSettings {
			client.Overrides = append(client.Overrides, opensshreport.ClientOverride{
				File: other.File, Condition: other.Condition, Value: other.Value,
			})
		}
		// The authorities the machine's known hosts files (ssh reads them all)
		// trust to sign host certificates. (Users' own known_hosts files are
		// not read, as with their ssh config.)
		for _, name := range knownHostsFiles(place.config, config.GlobalKnownHosts, config.SomeKnownHosts) {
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
// forSome are the setting's values for some connections: their files count too.
func knownHostsFiles(config, setting string, forSome []string) []string {
	folder := path.Dir(filepath.ToSlash(config))
	files, names := []string{}, sysconfig.SSHWords(setting)
	if setting == "" {
		files = append(files, folder+"/ssh_known_hosts", folder+"/ssh_known_hosts2")
	}
	for _, some := range forSome {
		names = append(names, sysconfig.SSHWords(some)...)
	}
	for _, name := range names {
		// Windows' own settings write its folder this way.
		name = filepath.ToSlash(strings.Replace(name, "__PROGRAMDATA__", path.Dir(folder), 1))
		if (path.IsAbs(name) || filepath.IsAbs(name)) && !slices.Contains(files, name) {
			files = append(files, name)
		}
	}
	return files
}
