package openssh

// This file reads the OpenSSH server's settings (package sysconfig) and
// works out whether its key exchange list includes a post-quantum one.

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/sshkey"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/policyfiles"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/util/vercmp"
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

// collectServers finds each sshd, and reads its version and settings. The
// crypto policy is read again here (a read of a few small files), as sshd
// on RHEL 8 is given it on its command line and so it wins over sshd_config.
func collectServers(report *hostreport.Report, root string) {
	policy, _ := policyfiles.Read(root) // an error is reported with the crypto policy
	// Every key read from the authorized keys files, until they are sorted
	// into each server's lists below.
	keysOf := map[*opensshreport.AuthorizedKeys][]authorizedKey{}
	defer func() { sortAuthorizedKeys(keysOf) }()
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
		server := opensshreport.Server{
			Software: "OpenSSH", Path: config.Path, Files: config.Files,
			Program: program, Version: version, WindowsBuild: windowsBuild,
			KexSetting: config.KexAlgorithms, KexSetIn: config.KexFile,
			Unreadable: config.Unreadable, KeyExchange: []settingreport.Algorithm{}, HostKeyAlgorithms: []settingreport.Algorithm{},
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
						settingreport.Algorithm{Name: name, Primitives: orEmpty(sshreport.KeyExchangePrimitives(name))})
				}
			}
		}
		server.HostKeyAlgorithms = allowedNames(server.HostKeyAlgorithmsSetting, server.HostKeyAlgorithmsSetIn,
			func(name string) []string { return sshreport.HostKeyAlgorithmPrimitives(name) })
		authorized, keys := readAuthorizedKeys(root, config.AuthorizedKeysFile, config.AuthorizedKeysCommand)
		server.AuthorizedKeys = authorized
		keysOf[authorized] = keys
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
		if config.TrustedUserCAKeys != "" && !strings.EqualFold(config.TrustedUserCAKeys, "none") {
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

// hostKeyOffered says whether a HostKeyAlgorithms setting lets sshd present
// a host key of this type. The setting is one of:
//
//   - none: sshd's default, which offers every key type but the old ones that
//     it has dropped (inDefaultHostKeys);
//   - a plain list: the key is offered if one of its algorithms matches a
//     name or wildcard in the list (or, when the key has a certificate, one of
//     the certificate's);
//   - "+list" or "^list": the default, with names added or put first;
//   - "-list": the default with the matching names taken out. The key is
//     offered if one of its algorithms is left.
//
// An RSA key can sign as rsa-sha2-512, rsa-sha2-256 and, in OpenSSH before
// 8.8 (or when the version is not known), ssh-rsa. Each algorithm also has a
// certificate form ("-cert-v01@openssh.com"), which a HostCertificate line
// uses. A key with no certificate cannot be offered in that form, so those
// names count only when hasCertificate says it has one.
func hostKeyOffered(keyType, setting, version string, hasCertificate bool) bool {
	operator := byte(0)
	if setting != "" && strings.IndexByte("+-^", setting[0]) >= 0 {
		operator, setting = setting[0], setting[1:]
	}
	patterns := strings.Split(setting, ",")

	for _, name := range hostKeyAlgorithmsFor(keyType) {
		forms := []string{name}
		if hasCertificate {
			forms = append(forms, certificateForm(name))
		}
		for _, form := range forms {
			offered, inDefault := matchesAny(patterns, form), inDefaultHostKeys(name, version)
			switch {
			case operator == '-':
				offered = inDefault && !offered
			case operator != 0 || setting == "":
				offered = inDefault || offered
			}
			if offered {
				return true
			}
		}
	}
	return false
}

// inDefaultHostKeys says whether sshd's default list has a host key algorithm:
// all of them but DSA from OpenSSH 7.0 and RSA with SHA-1 from 8.8.
func inDefaultHostKeys(name, version string) bool {
	switch name {
	case "ssh-dss":
		return !vercmp.AtLeast(version, 7, 0)
	case "ssh-rsa":
		return !vercmp.AtLeast(version, 8, 8)
	}
	return true
}

// hasCertificate says whether one of the HostCertificate files is for a key
// of this type.
func hasCertificate(certificates []opensshreport.HostCertificate, keyType string) bool {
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
	if name == sshkey.MLDSA44Ed25519 {
		return name + "-cert" // the one type whose certificate has a name of its own
	}
	return strings.TrimSuffix(name, "@openssh.com") + "-cert-v01@openssh.com"
}

// matchesAny says whether a name matches any of the patterns (which may use
// "*" and "?"). One that starts with "!" is an exception: a name that matches
// it matches none of them.
func matchesAny(patterns []string, name string) bool {
	matches := false
	for _, pattern := range patterns {
		pattern, except := strings.CutPrefix(strings.TrimSpace(pattern), "!")
		if ok, _ := path.Match(pattern, name); ok {
			if except {
				return false
			}
			matches = true
		}
	}
	return matches
}

// readSSHHostCertificates describes the certificates the HostCertificate
// lines name. now is the time to judge expiry by.
func readSSHHostCertificates(root string, named []string, now time.Time) []opensshreport.HostCertificate {
	found := []opensshreport.HostCertificate{}
	for _, file := range named {
		cert := opensshreport.HostCertificate{Path: file, Principals: []string{}, Key: settingreport.Algorithm{Primitives: []string{}},
			Authority: settingreport.Algorithm{Primitives: []string{}}}
		data, err := regularfile.Read(filepath.Join(root, file))
		if err != nil {
			cert.Note = "could not read " + file
			found = append(found, cert)
			continue
		}
		report, ok := sshkey.ParseFile(data)
		if !ok || report.Certificate == nil {
			cert.Note = file + " holds no OpenSSH certificate Clavesight understands"
			found = append(found, cert)
			continue
		}
		c := report.Certificate
		cert.Type, cert.KeyKind, cert.Bits, cert.Curve = report.KeyType, report.Algorithm, report.Bits, report.Curve
		cert.Key = settingreport.Algorithm{Name: report.KeyType, Primitives: orEmpty(certinfo.KeyPrimitives(report.Algorithm, int(report.Bits), report.Curve))}
		cert.KeyID, cert.Serial, cert.ValidAfter, cert.ValidBefore = c.KeyID, c.Serial, c.ValidAfter, c.ValidBefore
		cert.Principals = c.ValidPrincipals
		if end, err := time.Parse(time.RFC3339, c.ValidBefore); err == nil && end.Before(now) {
			cert.Expired = true
		}
		cert.AuthorityKind, cert.AuthorityBits, cert.AuthorityCurve, cert.AuthoritySHA256 =
			c.SigningKeyAlgorithm, c.SigningKeyBits, c.SigningKeyCurve, c.SigningKeySHA256
		cert.Authority = settingreport.Algorithm{Name: c.SigningKeyType,
			Primitives: orEmpty(certinfo.KeyPrimitives(c.SigningKeyAlgorithm, int(c.SigningKeyBits), c.SigningKeyCurve))}
		found = append(found, cert)
	}
	return found
}

// defaultHostKeyFiles are the files sshd uses when the configuration has no
// HostKey line.
var defaultHostKeyFiles = []string{"ssh_host_rsa_key", "ssh_host_ecdsa_key", "ssh_host_ed25519_key", "ssh_host_mldsa44_ed25519_key"}

// readSSHHostKeys describes the server's host keys. configFolder is where
// sshd_config is, which is also where the default key files are. Only the
// public halves (.pub) are read. A HostKey line can name the public half
// itself, when an agent holds the private one (HostKeyAgent).
func readSSHHostKeys(root, configFolder string, named []string) []opensshreport.HostKey {
	keys := []opensshreport.HostKey{}
	explicit := len(named) > 0
	if !explicit {
		for _, name := range defaultHostKeyFiles {
			named = append(named, filepath.Join(configFolder, name))
		}
	}
	for _, path := range named {
		public := strings.TrimSuffix(path, ".pub") + ".pub"
		data, err := regularfile.Read(filepath.Join(root, public))
		if err != nil {
			// A default file that is not there is normal (a server
			// may make only some key types), but one named in the
			// configuration, or a private key without its public half, is
			// worth saying.
			_, statErr := os.Stat(filepath.Join(root, path))
			if explicit || statErr == nil {
				keys = append(keys, opensshreport.HostKey{Path: path, Algorithm: settingreport.Algorithm{Primitives: []string{}},
					Note: "public key file " + public + " could not be read"})
			}
			continue
		}
		report, ok := sshkey.ParseFile(data)
		if !ok {
			keys = append(keys, opensshreport.HostKey{Path: path, Algorithm: settingreport.Algorithm{Primitives: []string{}},
				Note: public + " holds no key Clavesight understands"})
			continue
		}
		keys = append(keys, opensshreport.HostKey{
			Path: path, Type: report.KeyType, Kind: report.Algorithm, Bits: report.Bits, Curve: report.Curve,
			SHA256Fingerprint: report.SHA256Fingerprint,
			Algorithm:         settingreport.Algorithm{Name: report.KeyType, Primitives: orEmpty(certinfo.KeyPrimitives(report.Algorithm, int(report.Bits), report.Curve))},
		})
	}
	return keys
}

// serverParts gives the readiness of each OpenSSH server whose
// settings were read. ok is false when there is nothing to go on, and the
// crypto policy or package version must be used instead.
func serverParts(report *hostreport.Report) (parts []hostreport.PQPart, ok bool) {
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
