package hostscan

// This file reads the OpenSSH server's settings (package sysconfig) and
// works out whether its key exchange list includes a post-quantum one.

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/judge/certinfo"
	"github.com/clavesight/clavesight/internal/judge/pqc"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/scan/protocols/sshscan"
)

// sshdPlace is where one OpenSSH server keeps its settings, and where its
// program may be.
type sshdPlace struct {
	config   string
	programs []string
}

// sshdPlaces are the places looked in. FreeBSD can have two servers: the
// base system's and the openssh-portable port's.
func sshdPlaces() []sshdPlace {
	if runtime.GOOS == "windows" {
		system := filepath.Join(os.Getenv("SystemRoot"), "System32")
		if libfiles.Uses32BitView() {
			system = filepath.Join(os.Getenv("SystemRoot"), "Sysnative")
		}
		programs := []string{
			filepath.Join(system, "OpenSSH", "sshd.exe"), // Windows' own
			filepath.Join(os.Getenv("ProgramW6432"), "OpenSSH", "sshd.exe"),
		}
		// The service's program first: it is the server in use.
		if service := sshdServiceProgram(); service != "" {
			if libfiles.Uses32BitView() {
				service = strings.Replace(strings.ToLower(service), `\system32\`, `\sysnative\`, 1)
			}
			programs = append([]string{service}, programs...)
		}
		return []sshdPlace{{config: filepath.Join(os.Getenv("ProgramData"), "ssh", "sshd_config"), programs: programs}}
	}
	return []sshdPlace{
		{"/etc/ssh/sshd_config", []string{"/usr/sbin/sshd"}},
		{"/usr/local/etc/ssh/sshd_config", []string{"/usr/local/sbin/sshd"}},
	}
}

// programOf takes the program out of a service's command line, which may be
// in quotes and have options after it.
func programOf(command string) string {
	command = strings.TrimSpace(command)
	if rest, quoted := strings.CutPrefix(command, `"`); quoted {
		program, _, _ := strings.Cut(rest, `"`)
		return program
	}
	if end := strings.Index(strings.ToLower(command), ".exe"); end >= 0 {
		return command[:end+4]
	}
	return command
}

// collectSSHServers finds each sshd, and reads its version and settings.
// policy is the crypto policy as read (nil without one).
func collectSSHServers(report *hostreport.Report, root string, policy *sysconfig.CryptoPolicy, found *collection) {
	for _, place := range sshdPlaces() {
		program, version, windowsBuild := "", "", false
		for _, path := range place.programs {
			if v, windows, found := sysconfig.SSHDVersion(root, path); found {
				program, version, windowsBuild = path, v, windows
				break
			}
		}
		configPath := place.config
		config := sysconfig.ReadSSHDConfig(root, configPath)
		if config == nil {
			// Windows writes sshd_config only when the server first
			// starts; until then its defaults are what it will use.
			if program == "" || runtime.GOOS != "windows" {
				continue
			}
			config = &sysconfig.SSHDConfig{Path: configPath, Files: []string{}}
		}
		server := hostreport.SSHServer{
			Path: config.Path, Files: config.Files,
			Program: program, Version: version, WindowsBuild: windowsBuild,
			KexSetting: config.KexAlgorithms, KexSetIn: config.KexFile,
			Unreadable: config.Unreadable, KeyExchange: []hostreport.Algorithm{}, HostKeyAlgorithms: []hostreport.Algorithm{},
			HostKeyAlgorithmsSetting: config.HostKeyAlgorithms, HostKeyAlgorithmsSetIn: config.HostKeyAlgorithmsFile,
			HostKeysUnreadable: config.HostKeysUnreadable,
		}
		// RHEL 8 gives sshd the crypto policy on its command line, which
		// wins over sshd_config.
		if policy != nil && policy.SSHOnCommandLine && configPath == "/etc/ssh/sshd_config" && !sysconfig.SSHCryptoPolicyOptOut(root) {
			server.KexSetting = strings.Join(policy.SSHServerKeyExchange, ",")
			server.KexSetIn, server.Unreadable = policy.SSHSettingsFile, ""
			server.HostKeyAlgorithmsSetting = strings.Join(policy.SSHServerHostKeys, ",")
			server.HostKeyAlgorithmsSetIn, server.HostKeysUnreadable = policy.SSHSettingsFile, ""
		}
		// The names the file itself allows. Those from the crypto policy
		// are already listed and classified there.
		if !strings.HasPrefix(server.KexSetIn, "/etc/crypto-policies/") && !strings.HasPrefix(server.KexSetting, "-") {
			for _, name := range strings.Split(strings.TrimLeft(server.KexSetting, "+^"), ",") {
				if name = strings.TrimSpace(name); name != "" {
					server.KeyExchange = append(server.KeyExchange,
						hostreport.Algorithm{Name: name, Primitives: orEmpty(sshreport.KeyExchangePrimitives(name))})
				}
			}
		}
		server.HostKeyAlgorithms = allowedNames(server.HostKeyAlgorithmsSetting, server.HostKeyAlgorithmsSetIn,
			func(name string) []string { return sshreport.HostKeyAlgorithmPrimitives(name) })
		authorized, keys := readAuthorizedKeys(root, config.AuthorizedKeysFile, config.AuthorizedKeysCommand)
		server.AuthorizedKeys = authorized
		found.authorizedKeys[authorized] = keys
		if config.Unreadable != "" && config.AuthorizedKeysFile == "" {
			server.AuthorizedKeys.Files += " (sshd's default, assumed: " + config.Unreadable + " could not be read)"
		}
		server.CiphersSetting, server.CiphersSetIn = config.Ciphers, config.CiphersFile
		server.MACsSetting, server.MACsSetIn = config.MACs, config.MACsFile
		if policy != nil && policy.SSHOnCommandLine && configPath == "/etc/ssh/sshd_config" && !sysconfig.SSHCryptoPolicyOptOut(root) {
			if len(policy.SSHServerCiphers) > 0 {
				server.CiphersSetting, server.CiphersSetIn = strings.Join(policy.SSHServerCiphers, ","), policy.SSHSettingsFile
			}
			if len(policy.SSHServerMACs) > 0 {
				server.MACsSetting, server.MACsSetIn = strings.Join(policy.SSHServerMACs, ","), policy.SSHSettingsFile
			}
		}
		server.Ciphers = symmetricNames(server.CiphersSetting, sshreport.CipherPrimitives)
		server.MACs = symmetricNames(server.MACsSetting, sshreport.MACPrimitives)
		server.HostKeys = readSSHHostKeys(root, filepath.Dir(configPath), config.HostKeys)
		server.HostCertificates = readSSHHostCertificates(root, config.HostCertificates, time.Now())
		if config.TrustedUserCAKeys != "" {
			server.UserCAKeys = readAuthorityKeys(root, config.TrustedUserCAKeys, false)
		}
		for i := range server.HostKeys {
			key := &server.HostKeys[i]
			key.NotOffered = key.Type != "" && !hostKeyOffered(key.Type, server.HostKeyAlgorithmsSetting, version,
				hasCertificate(server.HostCertificates, key.Type))
		}
		if config.Unreadable != "" && server.Unreadable != "" {
			report.Notes = append(report.Notes, "Could not read "+server.Unreadable+
				", so the SSH server's key exchange settings are not known; run as administrator (root).")
		}
		report.SSHServers = append(report.SSHServers, server)
	}
}

// allowedNames lists the algorithm names in a setting such as
// HostKeyAlgorithms, leaving out a leading "+", "-" or "^" and the names
// that come from the crypto policy (already listed there). Names with
// wildcards are kept as written, with no primitives.
func allowedNames(setting, setIn string, primitives func(string) []string) []hostreport.Algorithm {
	names := []hostreport.Algorithm{}
	if strings.HasPrefix(setIn, "/etc/crypto-policies/") || strings.HasPrefix(setting, "-") {
		return names
	}
	for _, name := range strings.Split(strings.TrimLeft(setting, "+^"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, hostreport.Algorithm{Name: name, Primitives: orEmpty(primitives(name))})
		}
	}
	return names
}

// symmetricNames lists the names in a Ciphers or MACs setting, leaving out
// a leading "+" or "^" (names added to the default, or put first). A "-"
// setting removes names from the default, so it lists none. Unlike the
// key exchange names, those from the crypto policy are listed here too, as
// the crypto policy section does not show ciphers and MACs.
func symmetricNames(setting string, primitives func(string) []string) []hostreport.Algorithm {
	names := []hostreport.Algorithm{}
	if strings.HasPrefix(setting, "-") {
		return names
	}
	for _, name := range strings.Split(strings.TrimLeft(setting, "+^"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, hostreport.Algorithm{Name: name, Primitives: orEmpty(primitives(name))})
		}
	}
	return names
}

// hostKeyOffered says whether a HostKeyAlgorithms setting lets sshd present
// a host key of this type. The setting is one of:
//
//   - none: sshd's default, which offers every key type;
//   - a plain list: the key is offered if one of its algorithms matches a
//     name or wildcard in the list (or, when the key has a certificate, one of
//     the certificate's);
//   - "+list" or "^list": the default, with names added or put first, so
//     every key type is still offered;
//   - "-list": the default with the matching names taken out. The key is
//     offered if one of its algorithms is left.
//
// An RSA key can sign as rsa-sha2-512, rsa-sha2-256 and, in OpenSSH before
// 8.8 (or when the version is not known), ssh-rsa. Each algorithm also has a
// certificate form ("-cert-v01@openssh.com"), which a HostCertificate line
// uses. A key with no certificate cannot be offered in that form, so those
// names count only when hasCertificate says it has one.
func hostKeyOffered(keyType, setting, version string, hasCertificate bool) bool {
	if setting == "" || setting[0] == '+' || setting[0] == '^' {
		return true
	}
	removing := setting[0] == '-'
	patterns := strings.Split(strings.TrimLeft(setting, "-"), ",")

	for _, name := range hostKeyAlgorithmsFor(keyType) {
		forms := []string{name}
		if hasCertificate {
			forms = append(forms, certificateForm(name))
		}
		for _, form := range forms {
			if removing {
				// In the default list unless it is ssh-rsa on a release
				// that no longer offers it.
				inDefault := name != "ssh-rsa" || version == "" || !libfiles.AtLeast(version, 8, 8, 0)
				if inDefault && !matchesAny(patterns, form) {
					return true
				}
			} else if matchesAny(patterns, form) {
				return true
			}
		}
	}
	return false
}

// hasCertificate says whether one of the HostCertificate files is for a key
// of this type.
func hasCertificate(certificates []hostreport.SSHHostCertificate, keyType string) bool {
	for _, c := range certificates {
		if c.Type == certificateForm(keyType) {
			return true
		}
	}
	return false
}

// hostKeyAlgorithmsFor lists the algorithm names a host key of this type can
// sign with.
func hostKeyAlgorithmsFor(keyType string) []string {
	if keyType == "ssh-rsa" {
		return []string{"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}
	}
	return []string{keyType}
}

// certificateForm is an algorithm's name for a certificate:
// "ssh-ed25519" gives "ssh-ed25519-cert-v01@openssh.com", and "sk-ssh-ed25519@
// openssh.com" gives "sk-ssh-ed25519-cert-v01@openssh.com".
func certificateForm(name string) string {
	return strings.TrimSuffix(name, "@openssh.com") + "-cert-v01@openssh.com"
}

// matchesAny says whether a name matches any of the patterns (which may use
// "*" and "?").
func matchesAny(patterns []string, name string) bool {
	for _, pattern := range patterns {
		if ok, _ := path.Match(strings.TrimSpace(pattern), name); ok {
			return true
		}
	}
	return false
}

// readSSHHostCertificates describes the certificates the HostCertificate
// lines name. now is the time to judge expiry by.
func readSSHHostCertificates(root string, named []string, now time.Time) []hostreport.SSHHostCertificate {
	found := []hostreport.SSHHostCertificate{}
	for _, file := range named {
		cert := hostreport.SSHHostCertificate{Path: file, Principals: []string{}, Key: hostreport.Algorithm{Primitives: []string{}},
			Authority: hostreport.Algorithm{Primitives: []string{}}}
		data, err := regularfile.Read(filepath.Join(root, file))
		if err != nil {
			cert.Note = "could not read " + file
			found = append(found, cert)
			continue
		}
		report, ok := sshscan.ParsePublicKeyFile(data)
		if !ok || report.Certificate == nil {
			cert.Note = file + " holds no OpenSSH certificate clavesight understands"
			found = append(found, cert)
			continue
		}
		c := report.Certificate
		cert.Type, cert.KeyKind, cert.Bits, cert.Curve = report.KeyType, report.Algorithm, report.Bits, report.Curve
		cert.Key = hostreport.Algorithm{Name: report.KeyType, Primitives: orEmpty(certinfo.KeyPrimitives(report.Algorithm, report.Bits, report.Curve))}
		cert.KeyID, cert.Serial, cert.ValidAfter, cert.ValidBefore = c.KeyID, c.Serial, c.ValidAfter, c.ValidBefore
		cert.Principals = c.ValidPrincipals
		if end, err := time.Parse(time.RFC3339, c.ValidBefore); err == nil && end.Before(now) {
			cert.Expired = true
		}
		cert.AuthorityKind, cert.AuthorityBits, cert.AuthorityCurve, cert.AuthoritySHA256 =
			c.SigningKeyAlgorithm, c.SigningKeyBits, c.SigningKeyCurve, c.SigningKeySHA256
		cert.Authority = hostreport.Algorithm{Name: c.SigningKeyType,
			Primitives: orEmpty(certinfo.KeyPrimitives(c.SigningKeyAlgorithm, c.SigningKeyBits, c.SigningKeyCurve))}
		found = append(found, cert)
	}
	return found
}

// defaultHostKeyFiles are the files sshd uses when the configuration has no
// HostKey line.
var defaultHostKeyFiles = []string{"ssh_host_rsa_key", "ssh_host_ecdsa_key", "ssh_host_ed25519_key"}

// readSSHHostKeys describes the server's host keys. configFolder is where
// sshd_config is, which is also where the default key files are. Only the
// public halves (.pub) are read.
func readSSHHostKeys(root, configFolder string, named []string) []hostreport.SSHHostKey {
	keys := []hostreport.SSHHostKey{}
	explicit := len(named) > 0
	if !explicit {
		for _, name := range defaultHostKeyFiles {
			named = append(named, filepath.Join(configFolder, name))
		}
	}
	for _, path := range named {
		data, err := regularfile.Read(filepath.Join(root, path+".pub"))
		if err != nil {
			// A default file that is not there is normal (a server
			// may make only some key types), but one named in the
			// configuration, or a private key without its public half, is
			// worth saying.
			_, statErr := os.Stat(filepath.Join(root, path))
			if explicit || statErr == nil {
				keys = append(keys, hostreport.SSHHostKey{Path: path, Algorithm: hostreport.Algorithm{Primitives: []string{}},
					Note: "public key file " + path + ".pub could not be read"})
			}
			continue
		}
		report, ok := sshscan.ParsePublicKeyFile(data)
		if !ok {
			keys = append(keys, hostreport.SSHHostKey{Path: path, Algorithm: hostreport.Algorithm{Primitives: []string{}},
				Note: path + ".pub holds no key clavesight understands"})
			continue
		}
		keys = append(keys, hostreport.SSHHostKey{
			Path: path, Type: report.KeyType, Kind: report.Algorithm, Bits: report.Bits, Curve: report.Curve,
			SHA256Fingerprint: report.SHA256Fingerprint,
			Algorithm:         hostreport.Algorithm{Name: report.KeyType, Primitives: orEmpty(certinfo.KeyPrimitives(report.Algorithm, report.Bits, report.Curve))},
		})
	}
	return keys
}

// The post-quantum key exchanges in sshd's default list, and the version
// each joined it.
var defaultPQKex = []struct {
	name         string
	major, minor int
}{
	{"sntrup761x25519-sha512@openssh.com", 9, 0},
	{"sntrup761x25519-sha512", 9, 9},
	{"mlkem768x25519-sha256", 9, 9},
}

// isPQKex says whether a key exchange name is a post-quantum one.
func isPQKex(name string) bool {
	return pqc.HasKEM(sshreport.KeyExchangePrimitives(name))
}

// kexAnswer judges a KexAlgorithms setting. version is the server's ("" if
// not known), needed when sshd's default list is part of the answer: no
// setting, or one starting "+" (add to the default), "^" (put first) or
// "-" (remove from it; these may use wildcards).
func kexAnswer(setting, version string) (string, string) {
	operator := ""
	if setting != "" && strings.ContainsRune("+-^", rune(setting[0])) {
		operator, setting = setting[:1], setting[1:]
	}
	names := []string{}
	for _, name := range strings.Split(setting, ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, name)
		}
	}
	matches := func(kex string) bool {
		return slices.ContainsFunc(names, func(pattern string) bool {
			ok, _ := path.Match(pattern, kex)
			return ok
		})
	}

	// A list, or an addition, that names a post-quantum one: no need to
	// know the default.
	if operator != "-" {
		allowed := []string{}
		for _, name := range names {
			if isPQKex(name) {
				allowed = append(allowed, name)
			}
		}
		for _, kex := range defaultPQKex { // wildcards
			if matches(kex.name) && !slices.Contains(allowed, kex.name) {
				allowed = append(allowed, kex.name)
			}
		}
		if len(allowed) > 0 {
			return hostreport.ReadyYes, "KexAlgorithms allows " + strings.Join(allowed, ", ")
		}
		if operator == "" && len(names) > 0 {
			return hostreport.ReadyNo, "KexAlgorithms lists no post-quantum key exchange"
		}
	}

	if version == "" {
		return hostreport.ReadyUnknown, "sshd's default key exchanges apply, and its version is not known"
	}
	left := []string{}
	for _, kex := range defaultPQKex {
		if libfiles.AtLeast(version, kex.major, kex.minor, 0) && !(operator == "-" && matches(kex.name)) {
			left = append(left, kex.name)
		}
	}
	switch {
	case len(left) > 0:
		return hostreport.ReadyYes, "sshd's default key exchanges include " + strings.Join(left, ", ")
	case operator == "-" && libfiles.AtLeast(version, 9, 0, 0):
		return hostreport.ReadyNo, "KexAlgorithms removes every post-quantum key exchange"
	}
	return hostreport.ReadyNo, "post-quantum key exchange on by default only from OpenSSH 9.0"
}

// windowsKexAnswer judges Microsoft's build, which got post-quantum key
// exchange later than other OpenSSH: 9.5, as shipped with Windows Server
// 2025, offers none (checked with a network scan, although the program
// holds the name of one), and the Windows port (github.com/PowerShell/
// Win32-OpenSSH) added mlkem768x25519-sha256 and sntrup761x25519-sha512 in
// 10.0: both its 10.0 and 10.4 previews offer them by default (checked
// with network scans).
func windowsKexAnswer(setting, version string) (string, string) {
	if version != "" && !libfiles.AtLeast(version, 10, 0, 0) {
		return hostreport.ReadyNo, "Microsoft's OpenSSH has post-quantum key exchange only from 10.0"
	}
	return kexAnswer(setting, version)
}

// sshServerParts gives the readiness of each OpenSSH server whose
// settings were read. ok is false when there is nothing to go on, and the
// crypto policy or package version must be used instead.
func sshServerParts(report *hostreport.Report) (parts []hostreport.PQPart, ok bool) {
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
		if server.Unreadable != "" {
			return nil, false
		}
		part := hostreport.PQPart{Protocol: "SSH", What: hostreport.VersionText("OpenSSH server", version), Path: server.Path}
		part.PostQuantum, part.Why = kexAnswer(server.KexSetting, version)
		if server.WindowsBuild {
			part.What = hostreport.VersionText("Windows OpenSSH server", version)
			part.PostQuantum, part.Why = windowsKexAnswer(server.KexSetting, version)
		}
		if server.KexSetIn != "" {
			part.Why += " (set in " + server.KexSetIn + ")"
		}
		parts = append(parts, part)
	}
	return parts, len(parts) > 0
}

// readAuthorityKeys reads a file of certificate authority keys: sshd's
// TrustedUserCAKeys (one key per line, like authorized_keys) or a known
// hosts file, where the authorities are the lines that start with
// "@cert-authority" followed by a host pattern. Other lines of a known hosts
// file (plain host keys, "@revoked") are not authorities and are left out.
func readAuthorityKeys(root, file string, knownHosts bool) []hostreport.SSHAuthorityKey {
	data, err := regularfile.Read(filepath.Join(root, file))
	if err != nil {
		if knownHosts && os.IsNotExist(err) {
			return nil // most machines have no such file
		}
		return []hostreport.SSHAuthorityKey{{File: file, Algorithm: hostreport.Algorithm{Primitives: []string{}}, Note: "could not read " + file}}
	}
	keys := []hostreport.SSHAuthorityKey{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hosts := ""
		if knownHosts {
			fields := strings.Fields(line)
			if len(fields) < 3 || fields[0] != "@cert-authority" {
				continue
			}
			hosts, line = fields[1], strings.Join(fields[2:], " ")
		}
		authority := hostreport.SSHAuthorityKey{File: file, Hosts: hosts, Algorithm: hostreport.Algorithm{Primitives: []string{}}}
		report, ok := sshscan.ParsePublicKeyFile([]byte(line))
		if !ok {
			authority.Note = "a line in " + file + " holds no key clavesight understands"
			keys = append(keys, authority)
			continue
		}
		authority.Type, authority.Kind, authority.Bits, authority.Curve = report.KeyType, report.Algorithm, report.Bits, report.Curve
		authority.SHA256Fingerprint = report.SHA256Fingerprint
		authority.Algorithm = hostreport.Algorithm{Name: report.KeyType, Primitives: orEmpty(certinfo.KeyPrimitives(report.Algorithm, report.Bits, report.Curve))}
		keys = append(keys, authority)
	}
	return keys
}
