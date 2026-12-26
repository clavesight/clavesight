package serviceconf

// The certificates that a machine or its users show to be let in: to a network by 802.1X
// (NetworkManager, wpa_supplicant), and to Kerberos by PKINIT; and the one that a Kerberos
// server shows for that.
//
//	client-cert=/etc/pki/me.pem                              NetworkManager's connections
//	client_cert="/etc/pki/me.pem"                            wpa_supplicant
//	pkinit_identity = FILE:/etc/krb5/kdc.pem,/etc/krb5/kdc.key    Kerberos
//
// The first two kinds of file hold passwords. Only the lines that name a file are looked at,
// and nothing else in them is kept.

import (
	"path"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// The programs they are listed under.
var (
	NetworkManager = Layout{Name: "NetworkManager", Programs: []string{"NetworkManager"}}
	WPASupplicant  = Layout{Name: "wpa_supplicant", Programs: []string{"wpa_supplicant"}}
	KerberosServer = Layout{Name: "Kerberos server", Programs: []string{"krb5kdc"}}
	KerberosClient = Layout{Name: "Kerberos client"}
)

// NetworkManagerCertificates gives those of the connections: "client-cert" and
// "private-key", and the same for the second phase of a login.
func NetworkManagerCertificates(root string) []NamedCertificate {
	files := []string{}
	// In /etc alone, a file may have a name without the ending, as older releases wrote it.
	for _, file := range rootfs.Glob(root, "/etc/NetworkManager/system-connections/*") {
		if ending := path.Ext(file); ending != ".rpmsave" && ending != ".rpmnew" && ending != ".bak" && !strings.HasSuffix(file, "~") {
			files = append(files, file)
		}
	}
	for _, folder := range []string{"/usr/lib", "/run"} {
		files = append(files, rootfs.Glob(root, folder+"/NetworkManager/system-connections/*.nmconnection")...)
	}
	return loginCertificates(root, files, "client-cert", "private-key", "phase2-client-cert", "phase2-private-key")
}

// WPASupplicantCertificates gives those of the networks in its files. The last setting of
// a kind before the next "network={" is the network's.
func WPASupplicantCertificates(root string) []NamedCertificate {
	return loginCertificates(root, rootfs.Glob(root, "/etc/wpa_supplicant/*.conf"), "client_cert", "private_key", "client_cert2", "private_key2")
}

// loginCertificates reads files of "name=value" lines. names are those of a certificate and
// its key, and then of a second pair.
func loginCertificates(root string, files []string, names ...string) []NamedCertificate {
	found := []NamedCertificate{}
	for _, file := range files {
		text, there := proxyFile(root, file)
		if !there {
			continue
		}
		set := map[string]string{}
		finish := func() {
			for i := 0; i < len(names); i += 2 {
				// A PKCS #12 file is both, and can be named as the key alone.
				certificate, key := set[names[i]], set[names[i+1]]
				if certificate == "" && isPKCS12(key) {
					certificate = key
				}
				if certificate != "" {
					found = append(found, NamedCertificate{Config: file, Certificate: certificate, Key: key})
				}
			}
			clear(set)
		}
		for line := range strings.Lines(text) {
			name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
			name = strings.TrimSpace(name)
			if name == "network" {
				finish()
				continue
			}
			for _, known := range names {
				if name == known {
					set[name] = namedFile(value)
				}
			}
		}
		finish()
	}
	return found
}

func isPKCS12(file string) bool {
	ending := strings.ToLower(path.Ext(file))
	return ending == ".p12" || ending == ".pfx"
}

// namedFile gives the full path in a value, "" if it is something else: a relative name, a
// key in a smart card ("pkcs11:...") or the certificate itself.
func namedFile(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, `"`) { // a note may follow (seen with wpa_supplicant 2.10)
		value, _, _ = strings.Cut(value[1:], `"`)
	}
	value = strings.TrimPrefix(value, "file://")
	if !path.IsAbs(value) || strings.Contains(value, "%{") {
		return ""
	}
	return value
}

// kerberosFiles are the settings of everything that uses Kerberos, a server too.
var kerberosFiles = []string{"/etc/krb5.conf", "/etc/krb5.conf.d/*", "/usr/local/etc/krb5.conf"}

// kerberosServerFiles are a server's own: Red Hat's, Debian's and FreeBSD's.
var kerberosServerFiles = []string{"/var/kerberos/krb5kdc/kdc.conf", "/etc/krb5kdc/kdc.conf", "/usr/local/var/krb5kdc/kdc.conf"}

// KerberosServerCertificates gives the certificate a server shows (pkinit_identity), and
// KerberosClientCertificates those that users of the machine log in with
// (pkinit_identities). Either may be in any of the files.
func KerberosServerCertificates(root string) []NamedCertificate {
	return kerberosCertificates(root, append(kerberosFiles[:len(kerberosFiles):len(kerberosFiles)], kerberosServerFiles...), "pkinit_identity")
}

// KerberosClientCertificates: see KerberosServerCertificates.
func KerberosClientCertificates(root string) []NamedCertificate {
	return kerberosCertificates(root, kerberosFiles, "pkinit_identities")
}

// kerberosReads says whether Kerberos reads a file with this name in a folder that its
// settings include: letters, digits, dashes and underscores, or anything ending in ".conf".
func kerberosReads(name string) bool {
	if strings.HasSuffix(name, ".conf") {
		return !strings.HasPrefix(name, ".")
	}
	return !strings.ContainsFunc(name, func(r rune) bool {
		return r != '-' && r != '_' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	})
}

func kerberosCertificates(root string, patterns []string, setting string) []NamedCertificate {
	found := []NamedCertificate{}
	for _, pattern := range patterns {
		for _, file := range rootfs.Glob(root, pattern) {
			if strings.HasSuffix(pattern, "/*") && !kerberosReads(path.Base(file)) {
				continue
			}
			text, _ := proxyFile(root, file)
			for line := range strings.Lines(text) {
				name, value, _ := strings.Cut(line, "=")
				if strings.TrimSpace(name) != setting {
					continue
				}
				kind, names, told := strings.Cut(strings.Trim(strings.TrimSpace(value), `"`), ":")
				if !told {
					kind, names = "FILE", kind
				}
				certificate, key, _ := strings.Cut(names, ",")
				if kind != "FILE" && kind != "PKCS12" || namedFile(certificate) == "" {
					continue // a folder, a smart card or a variable
				}
				found = append(found, NamedCertificate{Config: file, Certificate: namedFile(certificate), Key: namedFile(key)})
			}
		}
	}
	return found
}
