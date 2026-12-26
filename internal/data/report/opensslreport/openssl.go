// Package opensslreport is the part of a machine's report about OpenSSL's
// configuration files.
package opensslreport

import "github.com/clavesight/clavesight/internal/data/containerpaths"

// IncludedSetting is a TLS setting that is not in the configuration file itself
// but in one that it includes.
type IncludedSetting struct {
	Setting string `json:"setting"` // as in Settings
	Path    string `json:"path"`    // the file that has it
}

// RunningConfig is a configuration file that running programs were told to use, by
// OPENSSL_CONF or an option.
type RunningConfig struct {
	Path string `json:"path"`

	// Container names the running container that the programs are in ("Docker
	// container web"), "" for none. Path is then the file's place in it.
	Container string `json:"container,omitempty"`

	Programs []string `json:"programs"`

	// NamedBy is what named it, if not OPENSSL_CONF: Node.js's "--openssl-config". It is
	// "OPENSSL_CONF_INCLUDE" for OpenSSL's usual file, which no one named, where that variable
	// decides which files it includes.
	NamedBy string `json:"named_by,omitempty"`

	// StartsFrom is "nodejs_conf" for programs that read only the part of the file
	// that this name leads to, as most builds of Node.js do. DefaultSettings are
	// then those of that part.
	StartsFrom string `json:"starts_from,omitempty"`

	// Read is false if the file could not be read, when nothing below says
	// anything.
	Read             bool     `json:"read"`
	UsesCryptoPolicy bool     `json:"uses_crypto_policy"`
	Settings         []string `json:"settings"`

	// DefaultSettings are those of Settings that OpenSSL applies to every TLS
	// connection of a program that reads the file (see OpenSSLConfig).
	DefaultSettings []string `json:"default_settings"`

	IncludedSettings []IncludedSetting `json:"included_settings"` // as Config.IncludedSettings
}

// ContainerConfig is the openssl.cnf of an image or a container, or a file that it
// includes, with settings that OpenSSL applies to every TLS connection. One without
// any of its own is not listed: Path is always the file that has the settings, as an
// image can add a file to a folder that the image below it includes.
type ContainerConfig struct {
	// Container names the running container that was seen to use the file, and
	// Programs what in it does; or, with no Programs, one that the file is mounted
	// into and that need not be running. Path is then its place in the container.
	// With no Container, the file is one of an image's layers, or of a container
	// that need not be running, and Path is its place on the machine.
	Path      string   `json:"path"`
	Container string   `json:"container,omitempty"`
	Programs  []string `json:"programs"`

	DefaultSettings []string `json:"default_settings"` // as Config.DefaultSettings

	// UnusedIn is each image that has the file and whose OpenSSL does not read it. The scan adds the file to those it says the image hides, which is
	// what is saved (hostreport.ContainerImage).
	UnusedIn []containerpaths.Image `json:"-"`
}

// Config is what matters in one openssl.cnf file.
type Config struct {
	// Path is the file, for example "/etc/pki/tls/openssl.cnf", and
	// Libraries the OpenSSL library files that use it (often several
	// versions share one).
	Path      string   `json:"path"`
	Libraries []string `json:"libraries"`

	// UsesCryptoPolicy says whether it includes the system crypto
	// policy's settings, so the policy applies to OpenSSL.
	UsesCryptoPolicy bool     `json:"uses_crypto_policy"`
	Includes         []string `json:"includes"`

	// Providers lists the OpenSSL 3 providers it switches on.
	Providers []string `json:"providers"`

	// AutomaticProviders lists the providers OpenSSL loads by itself,
	// whatever the file says: "base" and "fips" when the system is in FIPS
	// mode and the OpenSSL is Red Hat's, which then uses only the fips
	// provider's algorithms.
	AutomaticProviders []string `json:"automatic_providers"`

	// Settings are TLS settings made in the file ("MinProtocol = TLSv1.3") or
	// in one that it includes, which add to or change the crypto policy's.
	Settings []string `json:"settings"`

	// DefaultSettings are those of Settings that OpenSSL applies to every TLS
	// connection of a program that reads the file. One in a section that the
	// file does not name for this does nothing, and is only in Settings.
	DefaultSettings []string `json:"default_settings"`

	// IncludedSettings says which of Settings are in a file that this one
	// includes, and in which.
	IncludedSettings []IncludedSetting `json:"included_settings"`
}
