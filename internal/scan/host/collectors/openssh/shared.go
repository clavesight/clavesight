package openssh

// What reading the server's settings and the client's share: the names a setting
// allows, and certificate authority keys.

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/sshkey"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// orEmpty turns nil into an empty list, so the JSON shows [] rather than
// null.
func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// allowedNames lists the algorithm names in a setting such as
// HostKeyAlgorithms, leaving out a leading "+", "-" or "^" and the names
// that come from the crypto policy (already listed there). Names with
// wildcards are kept as written, with no primitives.
func allowedNames(setting, setIn string, primitives func(string) []string) []settingreport.Algorithm {
	names := []settingreport.Algorithm{}
	if strings.HasPrefix(setIn, "/etc/crypto-policies/") || strings.HasPrefix(setting, "-") {
		return names
	}
	for _, name := range strings.Split(strings.TrimLeft(setting, "+^"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, settingreport.Algorithm{Name: name, Primitives: orEmpty(primitives(name))})
		}
	}
	return names
}

// listedNames lists the names in a setting such as Ciphers, leaving out
// a leading "+" or "^" (names added to the default, or put first). A "-"
// setting removes names from the default, so it lists none. Unlike the
// key exchange names, those from the crypto policy are listed here too, as
// the crypto policy section does not show such settings.
func listedNames(setting string, primitives func(string) []string) []settingreport.Algorithm {
	names := []settingreport.Algorithm{}
	if strings.HasPrefix(setting, "-") {
		return names
	}
	for _, name := range strings.Split(strings.TrimLeft(setting, "+^"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, settingreport.Algorithm{Name: name, Primitives: orEmpty(primitives(name))})
		}
	}
	return names
}

// signatureSettings gives the settings about keys that are written, in a fixed
// order. Those about logging in with a machine's key are left out while that is off, as
// Red Hat's crypto policy writes the list on every machine.
func signatureSettings(set sysconfig.SSHSignatures) []opensshreport.SignatureSetting {
	settings := []opensshreport.SignatureSetting{}
	for _, name := range []string{"HostKeyAlgorithms", sysconfig.PubkeyAccepted, sysconfig.CASignature,
		sysconfig.HostbasedAuthentication, sysconfig.HostbasedAccepted, sysconfig.RequiredRSASize} {
		if strings.HasPrefix(name, "Hostbased") && !set.HostbasedOn() {
			continue
		}
		if list, found := set[name]; found {
			algorithms := []settingreport.Algorithm{}
			if name != sysconfig.HostbasedAuthentication && name != sysconfig.RequiredRSASize { // these two are no lists
				algorithms = listedNames(list.Value, sshreport.HostKeyAlgorithmPrimitives)
			}
			settings = append(settings, opensshreport.SignatureSetting{Name: name, Setting: list.Value, SetIn: list.File, ForSome: list.ForSome,
				Algorithms: algorithms})
		}
	}
	return settings
}

// readAuthorityKeys reads a file of certificate authority keys: sshd's
// TrustedUserCAKeys (one key per line, like authorized_keys) or a known
// hosts file, where the authorities are the lines that start with
// "@cert-authority" followed by a host pattern. Other lines of a known hosts
// file (plain host keys, "@revoked") are not authorities and are left out.
func readAuthorityKeys(root, file string, knownHosts bool) []opensshreport.AuthorityKey {
	data, err := regularfile.Read(filepath.Join(root, file))
	if err != nil {
		if knownHosts && os.IsNotExist(err) {
			return nil // most machines have no such file
		}
		return []opensshreport.AuthorityKey{{File: file, Algorithm: settingreport.Algorithm{Primitives: []string{}}, Note: "could not read " + file}}
	}
	keys := []opensshreport.AuthorityKey{}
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
		authority := opensshreport.AuthorityKey{File: file, Hosts: hosts, Algorithm: settingreport.Algorithm{Primitives: []string{}}}
		report, ok := sshkey.ParseFile([]byte(line))
		if !ok {
			authority.Note = "a line in " + file + " holds no key Clavesight understands"
			keys = append(keys, authority)
			continue
		}
		authority.Type, authority.Kind, authority.Bits, authority.Curve = report.KeyType, report.Algorithm, report.Bits, report.Curve
		authority.SHA256Fingerprint = report.SHA256Fingerprint
		authority.Algorithm = settingreport.Algorithm{Name: report.KeyType, Primitives: orEmpty(certinfo.KeyPrimitives(report.Algorithm, int(report.Bits), report.Curve))}
		keys = append(keys, authority)
	}
	return keys
}
