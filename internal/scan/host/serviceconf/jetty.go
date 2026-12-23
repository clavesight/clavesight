package serviceconf

// Jetty's TLS port and the names in its keystore, from the settings in its
// base folder:
//
//	start.ini, start.d/*.ini:
//	  --module=ssl
//	  jetty.ssl.port=8443
//	  jetty.sslContext.keyStorePath=etc/keystore.p12
//	  jetty.sslContext.keyStorePassword=OBF:1v2j1uum1xtv1zej1zer1xtn1uvk1v1v
//
// Jetty chooses the certificate by the name the client sends, from those in
// the keystore, so the names in the keystore's certificates are the sites.
// The keystore is protected by a password, which the settings hold plain or
// "obfuscated" (OBF:, a reversible scrambling that only hides it from a
// passer-by). The password is used to open that one keystore, and is not
// kept or shown. A password that is not readable (CRYPT:, MD5:, or one held
// elsewhere) leaves the keystore closed.
//
// Not read: settings given on the command line, in a jetty-ssl-context.xml,
// or in a start module of the Jetty home rather than the base.

import (
	"crypto/x509"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/certread"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// maxJettySetting is the most of one settings file that is read, and
// maxKeystore the most of a keystore.
const (
	maxJettySetting = 1 << 20
	maxKeystore     = 8 << 20
)

// JettyPorts reads the TLS port of the Jetty whose base folder is base
// (inside root), with the names in its keystore. nil if its settings do not
// turn TLS on.
func JettyPorts(root, base string) []WebPort {
	if base == "" {
		return nil
	}
	settings, modules := jettySettings(root, base)
	if !modules["ssl"] && !modules["https"] && settings["jetty.ssl.port"] == "" && settings["jetty.sslContext.keyStorePath"] == "" {
		return nil
	}
	port, err := strconv.Atoi(settings["jetty.ssl.port"])
	if err != nil || port < 1 || port > 65535 {
		port = 8443 // Jetty's own default
	}
	result := WebPort{Port: port, Names: []string{}, Skipped: []string{}}

	store := settings["jetty.sslContext.keyStorePath"]
	if store == "" {
		store = "etc/keystore.p12" // Jetty's own default
	}
	store = strings.ReplaceAll(store, "${jetty.base}", base)
	if !path.IsAbs(store) {
		store = path.Join(base, store)
	}
	// The passwords to try: the store's, and the key's if it is another.
	// Only these two, from the settings, are tried.
	var passwords []string
	for _, key := range []string{"jetty.sslContext.keyStorePassword", "jetty.sslContext.keyManagerPassword"} {
		if password, ok := jettyPassword(settings[key]); ok && !contains(passwords, password) {
			passwords = append(passwords, password)
		}
	}
	result.Add(keystoreNames(root, store, passwords))
	return []WebPort{result}
}

// keystoreNames gives the DNS names in the certificates of a keystore,
// opening it with the first of the passwords that works (a JKS keystore's
// certificates need none). nil if it cannot be read. The passwords are the
// ones a server's own settings name for this keystore, never others.
func keystoreNames(root, file string, passwords []string) []string {
	data, err := rootfs.ReadFile(root, file, maxKeystore)
	if err != nil || data == nil {
		return nil
	}
	return namesIn(data, passwords)
}

// namesIn gives the DNS names in the certificates of a keystore's contents,
// as keystoreNames does for a file.
func namesIn(data []byte, passwords []string) []string {
	for _, password := range append(passwords, "") {
		keystore, err := certread.ReadKeystoreWithPassword(data, password)
		// With an error there may still be certificates: one of the others
		// could not be read, or an entry of another kind ended the reading.
		if err != nil && len(keystore.Certificates) == 0 {
			continue
		}
		return certificateNames(keystore.Certificates)
	}
	return nil
}

// pemNames gives the DNS names of a server's certificate in PEM (or DER): the
// first in the data, as those after it are the CAs that signed it. nil if there
// is none.
func pemNames(data []byte) []string {
	found, _ := certread.ParseCertificates(data)
	if len(found) == 0 {
		return nil
	}
	return found[0].DNSNames
}

// pemFileNames is pemNames for a file.
func pemFileNames(root, file string) []string {
	data, err := rootfs.ReadFile(root, file, maxKeystore)
	if err != nil {
		return nil
	}
	return pemNames(data)
}

func contains(list []string, item string) bool {
	for _, s := range list {
		if s == item {
			return true
		}
	}
	return false
}

// certificateNames gives the DNS names of the certificates that are not
// authorities: the ones a client could be given.
func certificateNames(certificates []*x509.Certificate) []string {
	names := []string{}
	for _, c := range certificates {
		if c.IsCA {
			continue
		}
		names = append(names, c.DNSNames...)
	}
	return names
}

// jettySettings reads the "name=value" lines of the base folder's start.ini
// and start.d/*.ini (in name order), and the modules they turn on
// ("--module=ssl,http2" or "--add-modules=ssl"). A later file's value stands,
// but one written "name?=value" counts only if there is none yet.
func jettySettings(root, base string) (settings map[string]string, modules map[string]bool) {
	settings, modules = map[string]string{}, map[string]bool{}
	files := []string{path.Join(base, "start.ini")}
	if entries, err := rootfs.ReadDir(root, path.Join(base, "start.d")); err == nil {
		var names []string
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".ini") && !entry.IsDir() {
				names = append(names, entry.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			files = append(files, path.Join(base, "start.d", name))
		}
	}
	for _, file := range files {
		data, err := rootfs.ReadFile(root, file, maxJettySetting)
		if err != nil || data == nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			name, value, found := strings.Cut(line, "=")
			if !found {
				continue
			}
			name, value = strings.TrimSpace(name), strings.TrimSpace(value)
			switch name {
			case "--module", "--modules", "--add-modules", "--add-to-start":
				for _, module := range strings.Split(value, ",") {
					modules[strings.TrimSpace(module)] = true
				}
			default:
				if plain, isDefault := strings.CutSuffix(name, "?"); isDefault {
					if name = strings.TrimSpace(plain); settings[name] != "" {
						continue
					}
				}
				settings[name] = value
			}
		}
	}
	return settings, modules
}

// jettyPassword reads a password as the settings hold it: plain text, or
// "OBF:" followed by Jetty's scrambling. ok is false for one that cannot be
// read (CRYPT:, MD5:, an empty one, a damaged one).
func jettyPassword(text string) (password string, ok bool) {
	switch {
	case text == "":
		return "", false
	case strings.HasPrefix(text, "CRYPT:"), strings.HasPrefix(text, "MD5:"):
		return "", false
	case strings.HasPrefix(text, "OBF:"):
		return deobfuscate(strings.TrimPrefix(text, "OBF:"))
	}
	return text, true
}

// deobfuscate undoes Jetty's Password.obfuscate. Each plain byte became four
// base-36 digits of a number made from it and its mirror in the text; a
// character outside ASCII is written as "U" and four digits of a number
// whose high byte is the byte.
func deobfuscate(text string) (string, bool) {
	var result []byte
	for i := 0; i < len(text); {
		if text[i] == 'U' {
			i++
			if i+4 > len(text) {
				return "", false
			}
			n, err := strconv.ParseInt(text[i:i+4], 36, 32)
			if err != nil {
				return "", false
			}
			result = append(result, byte(n>>8))
			i += 4
			continue
		}
		if i+4 > len(text) {
			return "", false
		}
		n, err := strconv.ParseInt(text[i:i+4], 36, 32)
		if err != nil {
			return "", false
		}
		result = append(result, byte((int(n/256)+int(n%256)-254)/2))
		i += 4
	}
	return string(result), len(result) > 0
}
