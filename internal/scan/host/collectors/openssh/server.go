package openssh

// This file reads the OpenSSH server's settings (package sysconfig), its host keys
// and its certificates.

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/sshkey"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/policyfiles"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/subject/openssh"
)

// sshdPlace is where one OpenSSH server keeps its settings, and where its
// program may be.
type sshdPlace struct {
	config   string
	programs []string
	// named says that a running sshd was told of the settings file (-f).
	named bool
	// vendor is the distribution's own settings file, read if config is not there; ""
	// for none. The server's other files are beside config all the same.
	vendor string
	// given are the lines that it was given on its command line (-o and the like).
	given []string
}

// folder is where the server's other files are: beside its usual settings file, wherever
// the one it reads is.
func (p sshdPlace) folder() string {
	if p.named {
		return sshFolder(p.programs[0])
	}
	return filepath.Dir(p.config)
}

// sshFolder is the folder built into OpenSSH's programs, by where one of them is.
func sshFolder(program string) string {
	if strings.HasPrefix(program, "/usr/local/") {
		return "/usr/local/etc/ssh"
	}
	return "/etc/ssh"
}

// withNamed adds the settings files that running servers were told of, but for one that is
// there already, or is gone. Each is a server of its own: some machines have a second sshd
// for their administrators.
//
// Each gets what its server was given on the command line. Two servers can share a file and
// differ in that. Then it is not counted for either, and notes say so.
func withNamed(places []sshdPlace, root string, named []serviceconf.NamedStart) (all []sshdPlace, notes []string) {
	for _, start := range named {
		for _, file := range start.Files {
			if slices.ContainsFunc(places, func(p sshdPlace) bool { return p.config == file }) {
				continue
			}
			if _, err := regularfile.Stat(filepath.Join(root, file)); err == nil {
				places = append(places, sshdPlace{config: file, programs: []string{start.Program}, named: true})
			}
		}
	}
	for i := range places {
		place, seen := &places[i], false
		for _, start := range named {
			if !place.of(start) {
				continue
			}
			given := givenLines(start)
			if seen && !slices.Equal(place.given, given) {
				place.given = nil
				notes = append(notes, "Several SSH servers run with "+place.config+" and different options on their command lines. Those options are not counted.")
				break
			}
			place.given, seen = given, true
		}
	}
	return places, notes
}

// of says whether a server that was started like this is the one of this place.
func (p sshdPlace) of(start serviceconf.NamedStart) bool {
	if len(start.Files) > 0 {
		return slices.Contains(start.Files, p.config)
	}
	return !p.named && slices.Contains(p.programs, start.Program)
}

// givenLines writes the settings from a command line as sshd_config has them.
func givenLines(start serviceconf.NamedStart) []string {
	lines := []string{}
	for _, given := range start.Given {
		lines = append(lines, given.Name+" "+given.Value)
	}
	return lines
}

// withoutPolicy takes out the lines that only repeat the crypto policy, which RHEL 8 gives
// sshd on its command line. The report names the policy's own file for those.
func withoutPolicy(lines []string, policy *policyfiles.Policy) []string {
	return slices.DeleteFunc(slices.Clone(lines), func(line string) bool {
		name, value, _ := strings.Cut(line, " ")
		switch name {
		case "kexalgorithms":
			return value == strings.Join(policy.SSHServerKeyExchange, ",")
		case "ciphers":
			return value == strings.Join(policy.SSHServerCiphers, ",")
		case "macs":
			return value == strings.Join(policy.SSHServerMACs, ",")
		case "hostkeyalgorithms":
			return value == strings.Join(policy.SSHServerHostKeys, ",")
		case "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes":
			return value == policy.SSHServerPubkey
		case "casignaturealgorithms":
			return value == policy.SSHServerCASignature
		}
		return false
	})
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
		{config: "/etc/ssh/sshd_config", programs: []string{"/usr/sbin/sshd"}, vendor: vendorFolder + "/sshd_config"},
		{config: "/usr/local/etc/ssh/sshd_config", programs: []string{"/usr/local/sbin/sshd"}},
	}
}

// vendorFolder is where SUSE has the settings that come with OpenSSH, since Leap 16. A file
// of the same name in /etc/ssh is read in place of the one here.
const vendorFolder = "/usr/etc/ssh"

// settingsFile gives the settings file that an OpenSSH program reads: usual, or the
// distribution's own if usual is not there and the program knows of the other. program and
// the rest are found with locate.
func settingsFile(usual, vendor, program string, locate func(string) string) string {
	if vendor == "" || program == "" {
		return usual
	}
	if _, err := os.Lstat(locate(usual)); !errors.Is(err, fs.ErrNotExist) {
		return usual
	}
	if _, err := os.Stat(locate(vendor)); err != nil {
		return usual
	}
	if data, err := regularfile.Read(locate(program)); err != nil || !bytes.Contains(data, []byte(vendor)) {
		return usual
	}
	return vendor
}

// orNoPorts is the list, empty rather than nil: it is a list in the JSON.
func orNoPorts(ports []int) []int { return append([]int{}, ports...) }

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
// named are the ways in which running servers were told of a settings file.
func collectServers(report *hostreport.Report, root string, named []serviceconf.NamedStart) {
	policy, _ := policyfiles.Read(root) // an error is reported with the crypto policy
	// Every key read from the authorized keys files, until they are sorted
	// into each server's lists below.
	keysOf := map[*opensshreport.AuthorizedKeys][]authorizedKey{}
	defer func() { sortAuthorizedKeys(keysOf) }()
	places, notes := withNamed(sshdPlaces(), root, named)
	report.Notes = append(report.Notes, notes...)
	for _, place := range places {
		program, version, windowsBuild := "", "", false
		for _, path := range place.programs {
			if v, windows, found := sysconfig.SSHDVersion(root, path); found {
				program, version, windowsBuild = path, v, windows
				break
			}
		}
		configPath := place.config
		// RHEL 8 gives sshd the crypto policy on its command line, which
		// wins over sshd_config.
		onCommandLine := policy != nil && policy.SSHOnCommandLine && configPath == "/etc/ssh/sshd_config" && !sysconfig.SSHCryptoPolicyOptOut(root)
		if onCommandLine {
			place.given = withoutPolicy(place.given, policy)
		}
		configPath = settingsFile(configPath, place.vendor, program, func(name string) string { return filepath.Join(root, name) })
		config := sysconfig.ReadNamedSSHDConfig(root, configPath, place.folder(), place.given)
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
			HostKeysUnreadable: config.HostKeysUnreadable, Ports: orNoPorts(config.Ports),
		}
		if program != "" && !place.named { // the machine starts it with its usual file
			server.Starts = sshdStarts(root, program)
		}
		// What else was given there comes first (the unit has $OPTIONS before the policy).
		byHand := func(setIn string) bool { return setIn == sysconfig.SSHDCommandLine }
		if onCommandLine {
			if server.Unreadable = ""; !byHand(server.KexSetIn) {
				server.KexSetting, server.KexSetIn = strings.Join(policy.SSHServerKeyExchange, ","), policy.SSHSettingsFile
			}
			if server.HostKeysUnreadable = ""; !byHand(server.HostKeyAlgorithmsSetIn) {
				server.HostKeyAlgorithmsSetting, server.HostKeyAlgorithmsSetIn = strings.Join(policy.SSHServerHostKeys, ","), policy.SSHSettingsFile
			}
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
		if onCommandLine {
			if len(policy.SSHServerCiphers) > 0 && !byHand(server.CiphersSetIn) {
				server.CiphersSetting, server.CiphersSetIn = strings.Join(policy.SSHServerCiphers, ","), policy.SSHSettingsFile
			}
			for name, value := range map[string]string{sysconfig.PubkeyAccepted: policy.SSHServerPubkey, sysconfig.CASignature: policy.SSHServerCASignature} {
				if value != "" && !byHand(config.Signatures[name].File) {
					config.Signatures.Replace(name, value, policy.SSHSettingsFile)
				}
			}
			if len(policy.SSHServerMACs) > 0 && !byHand(server.MACsSetIn) {
				server.MACsSetting, server.MACsSetIn = strings.Join(policy.SSHServerMACs, ","), policy.SSHSettingsFile
			}
		}
		server.Ciphers = opensshreport.ListedNames(server.CiphersSetting, sshreport.CipherPrimitives)
		server.MACs = opensshreport.ListedNames(server.MACsSetting, sshreport.MACPrimitives)
		if config.HostKeysUnreadable == "" { // a file not read could say something else
			server.PubkeyAuthentication, server.PubkeyAuthenticationSetIn = config.PubkeyAuthentication, config.PubkeyAuthenticationFile
			server.PubkeyAuthenticationForSome = config.PubkeyAuthenticationForSome
			server.AuthenticationMethods, server.AuthenticationMethodsSetIn = config.AuthenticationMethods, config.AuthenticationMethodsFile
			server.AuthenticationMethodsForSome = config.AuthenticationMethodsForSome
		}
		server.SignatureSettings = signatureSettings(config.Signatures)
		server.HostKeys = readSSHHostKeys(root, place.folder(), config.HostKeys)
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
//     it has dropped, or did not have yet (openssh.InDefaultKeys);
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
	for _, name := range hostKeyAlgorithmsFor(keyType) {
		forms := []string{name}
		if hasCertificate {
			forms = append(forms, certificateForm(name))
		}
		for _, form := range forms {
			if openssh.ListAllows(setting, form, openssh.InDefaultKeys(name, version)) {
				return true
			}
		}
	}
	return false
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
// sshd's own files are, and so the default key files. Only the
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
