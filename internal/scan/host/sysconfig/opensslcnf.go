package sysconfig

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// OpenSSLConfig is what matters in OpenSSL's configuration file
// (openssl.cnf), and the files it includes, for cryptography.
type OpenSSLConfig struct {
	// Defaults are the TLS settings that OpenSSL applies to every connection
	// (systemDefaults), by name. Those of the crypto policy are not in it. A
	// program reads one of two parts of the file, and these are those of both:
	// UsualDefaults are what most programs get, and NodeDefaults what most builds
	// of Node.js get.
	Defaults, UsualDefaults, NodeDefaults []OpenSSLSetting

	// Path is the file read, for example /etc/pki/tls/openssl.cnf.
	Path string

	// Includes lists the files and folders it includes (".include"
	// lines, those of the included files too), and UsesCryptoPolicy says
	// whether one of them is the system crypto policy's OpenSSL settings, so
	// that the policy applies.
	Includes         []string
	UsesCryptoPolicy bool

	// Unread says which included files could not be read, and why, each as a
	// sentence without its full stop. One that does not exist is not among
	// them: OpenSSL passes over it, and so does this.
	Unread []string

	// Providers lists the OpenSSL 3 providers the file switches on
	// ("default", "legacy", "fips", "oqsprovider"), in alphabetical order.
	Providers []string

	// Settings lists the TLS settings made in the file and those it includes,
	// rather than through the crypto policy (MinProtocol, CipherString, Groups
	// and the like).
	Settings []OpenSSLSetting
}

// OpenSSLSetting is one TLS setting.
type OpenSSLSetting struct {
	Text string // "Groups = X25519"
	File string // the file that has it: OpenSSLConfig.Path, or one it includes
}

// SettingTexts gives the settings without their files.
func SettingTexts(settings []OpenSSLSetting) []string {
	texts := []string{}
	for _, setting := range settings {
		texts = append(texts, setting.Text)
	}
	return texts
}

// IncludedSettings gives those of Settings that are in an included file.
func (c *OpenSSLConfig) IncludedSettings() []opensslreport.IncludedSetting {
	included := []opensslreport.IncludedSetting{}
	for _, setting := range c.Settings {
		if setting.File != c.Path {
			included = append(included, opensslreport.IncludedSetting{Setting: setting.Text, Path: setting.File})
		}
	}
	return included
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
// The files it includes are read too (opensslinclude.go). The crypto policy's
// settings are left out: they are read separately (ReadCryptoPolicy).
func ReadOpenSSLConfig(root, openSSLDir string) (*OpenSSLConfig, error) {
	return ReadNamedOpenSSLConfig(root, filepath.Join(openSSLDir, "openssl.cnf"))
}

// ReadNamedOpenSSLConfig is ReadOpenSSLConfig for a file named in full, as
// OPENSSL_CONF does. root is "/", or the folder a running container's files are
// seen under: links are then followed as the container would.
func ReadNamedOpenSSLConfig(root, path string) (*OpenSSLConfig, error) {
	if rootfs.OwnMachine(root) {
		return readOpenSSLConfig(machineFiles{}, path)
	}
	return readOpenSSLConfig(containers.Rooted(root), path)
}

// ReadOpenSSLConfigIn is ReadNamedOpenSSLConfig for a file of a container or an
// image. The files named in the answer are the container's.
func ReadOpenSSLConfigIn(view *containers.View, path string) (*OpenSSLConfig, error) {
	return readOpenSSLConfig(view, path)
}

func readOpenSSLConfig(files openSSLFiles, path string) (*OpenSSLConfig, error) {
	data, err := regularfile.Read(files.Locate(path))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	reader := &openSSLReader{files: files, sections: map[string]map[string]openSSLValue{},
		config: &OpenSSLConfig{Path: path, Includes: []string{}, Providers: []string{}, Settings: []OpenSSLSetting{}}}
	reader.read(path, string(data), place{})

	config := reader.config
	config.Providers = reader.providers()
	config.Defaults = systemDefaults(reader.sections, usualConf, NodeConf)
	config.UsualDefaults = systemDefaults(reader.sections, usualConf)
	config.NodeDefaults = systemDefaults(reader.sections, NodeConf)
	return config, nil
}

// openSSLValue is the value of a name in a section, and where it was set.
type openSSLValue struct {
	text   string
	file   string
	policy bool // it is the crypto policy's
}

// providers gives the providers that are switched on. A "providers" line names the
// section with the list of them, which names each one's own section.
func (r *openSSLReader) providers() []string {
	found := []string{}
	for _, section := range r.sections {
		for provider, own := range r.sections[section["providers"].text] {
			on := strings.ToLower(r.sections[own.text]["activate"].text)
			if slices.Contains([]string{"1", "yes", "true", "on"}, on) && !slices.Contains(found, provider) {
				found = append(found, provider)
			}
		}
	}
	sort.Strings(found)
	return found
}

// The names that a program starts from. Most builds of Node.js have one of their own,
// and take no notice of the usual one (tried with 22.22.1 and 24.24.0).
const (
	usualConf = "openssl_conf"
	NodeConf  = "nodejs_conf"
)

// systemDefaults gives the TLS settings OpenSSL applies to every connection
// of a program that reads the file and starts from one of these names. They are
// found by a chain of names: the line "openssl_conf = A" before any section,
// then "ssl_conf = B" in [A], "system_default = C" in [B], and the settings
// in [C]. A setting in a section nothing leads to does nothing, and nor does one
// that the crypto policy sets again further on.
func systemDefaults(sections map[string]map[string]openSSLValue, applications ...string) []OpenSSLSetting {
	defaults := []OpenSSLSetting{}
	for _, application := range applications {
		top := sections[""][application].text
		if top == "" {
			top = sections["default"][application].text
		}
		for name, value := range sections[sections[sections[top]["ssl_conf"].text]["system_default"].text] {
			setting := OpenSSLSetting{Text: name + " = " + value.text, File: value.file}
			if tlsSettingNames[settingName(name)] && !value.policy && !slices.Contains(defaults, setting) {
				defaults = append(defaults, setting)
			}
		}
	}
	slices.SortFunc(defaults, func(a, b OpenSSLSetting) int { return strings.Compare(a.Text, b.Text) })
	return defaults
}
