package sysconfig

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// OpenSSLConfig is what matters in OpenSSL's configuration file
// (openssl.cnf) for cryptography.
type OpenSSLConfig struct {
	// Defaults are the settings for every TLS connection (systemDefaults).
	Defaults map[string]string

	// Path is the file read, for example /etc/pki/tls/openssl.cnf.
	Path string

	// Includes lists the files and folders it includes (".include"
	// lines), and UsesCryptoPolicy says whether one of them is the
	// system crypto policy's OpenSSL settings, so that the policy applies.
	Includes         []string
	UsesCryptoPolicy bool

	// Providers lists the OpenSSL 3 providers the file switches on
	// ("default", "legacy", "fips", "oqsprovider"), in alphabetical order.
	Providers []string

	// Settings lists TLS settings made in the file itself, rather than
	// through the crypto policy, as "name = value" (MinProtocol,
	// CipherString, Groups and the like).
	Settings []string
}

// tlsSettingNames are the openssl.cnf settings that change what TLS
// allows, as settingName gives them.
var tlsSettingNames = map[string]bool{
	"minprotocol": true, "maxprotocol": true, "protocol": true,
	"cipherstring": true, "ciphersuites": true, "groups": true, "curves": true,
	"signaturealgorithms": true, "options": true,
}

// settingName gives the plain name of a TLS setting. OpenSSL takes capitals
// and small letters alike, and leaves out whatever is before the first dot,
// which is there so that a name can be used twice ("TLS.MinProtocol" and
// "DTLS.MinProtocol").
func settingName(name string) string {
	if _, after, dotted := strings.Cut(name, "."); dotted {
		name = after
	}
	return strings.ToLower(name)
}

// ReadOpenSSLConfig reads openssl.cnf in the folder OpenSSL was built to
// use (its OPENSSLDIR, for example /etc/pki/tls). It returns nil (and no
// error) if the file does not exist.
//
// The file has [sections] of "name = value" lines. Providers are switched
// on like this (RHEL 9):
//
//	[provider_sect]
//	default = default_sect
//	##legacy = legacy_sect      (commented out: not switched on)
//	[default_sect]
//	activate = 1
//
// Only the file itself is read, not the files it includes: the crypto
// policy's settings are read separately (ReadCryptoPolicy).
func ReadOpenSSLConfig(root, openSSLDir string) (*OpenSSLConfig, error) {
	path := filepath.Join(openSSLDir, "openssl.cnf")
	return ReadOpenSSLConfigAt(filepath.Join(root, path), path)
}

// ReadNamedOpenSSLConfig is ReadOpenSSLConfig for a file named in full, as
// OPENSSL_CONF does. root is "/", or the folder a running container's files are
// seen under: links are then followed as the container would.
func ReadNamedOpenSSLConfig(root, path string) (*OpenSSLConfig, error) {
	return ReadOpenSSLConfigAt(rootfs.Locate(root, path), path)
}

// ReadOpenSSLConfigAt is ReadOpenSSLConfig for the file at real, which the report
// is to call path: one in a container, whose links have been followed already.
func ReadOpenSSLConfigAt(real, path string) (*OpenSSLConfig, error) {
	data, err := regularfile.Read(real)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	config := &OpenSSLConfig{Path: path, Includes: []string{}, Providers: []string{}, Settings: []string{}}
	section := ""
	providerSections := map[string]string{} // section name -> provider name
	providerListSections := map[string]bool{}
	activated := map[string]bool{} // section names with "activate = 1"
	sectionValues := map[string]map[string]string{}

	for _, line := range strings.Split(string(data), "\n") {
		if comment := strings.Index(line, "#"); comment >= 0 {
			line = line[:comment]
		}
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			section = strings.TrimSpace(line[1 : len(line)-1])
		case strings.HasPrefix(line, ".include"):
			// ".include /path" or ".include = /path"
			included := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(line, ".include")), "="))
			config.Includes = append(config.Includes, included)
			if strings.Contains(included, "/crypto-policies/") {
				config.UsesCryptoPolicy = true
			}
		default:
			name, value, found := strings.Cut(line, "=")
			if !found {
				continue
			}
			name, value = strings.TrimSpace(name), strings.Trim(strings.TrimSpace(value), "\"'")
			if sectionValues[section] == nil {
				sectionValues[section] = map[string]string{}
			}
			sectionValues[section][name] = value
			if name == "providers" {
				providerListSections[value] = true
			}
			if name == "activate" && slices.Contains([]string{"1", "yes", "true", "on"}, strings.ToLower(value)) {
				activated[section] = true
			}
			if tlsSettingNames[settingName(name)] {
				config.Settings = append(config.Settings, name+" = "+value)
			}
		}
	}

	// The provider list section names each provider's own section.
	for listSection := range providerListSections {
		for provider, providerSection := range sectionValues[listSection] {
			providerSections[providerSection] = provider
		}
	}
	for providerSection, provider := range providerSections {
		if activated[providerSection] {
			config.Providers = append(config.Providers, provider)
		}
	}
	sort.Strings(config.Providers)
	config.Defaults = systemDefaults(sectionValues)
	return config, nil
}

// systemDefaults gives the settings OpenSSL applies to every TLS connection
// of a program that reads the file. They are found by a chain of names: the
// line "openssl_conf = A" before any section (Node.js reads "nodejs_conf"),
// then "ssl_conf = B" in [A], "system_default = C" in [B], and the settings
// in [C]. A setting in a section nothing leads to does nothing. Included
// files are not followed.
func systemDefaults(sections map[string]map[string]string) map[string]string {
	defaults := map[string]string{}
	for _, application := range []string{"openssl_conf", "nodejs_conf"} {
		top := sections[""][application]
		if top == "" {
			top = sections["default"][application]
		}
		section := sections[sections[sections[top]["ssl_conf"]]["system_default"]]
		for name, value := range section {
			defaults[name] = value
		}
	}
	return defaults
}
