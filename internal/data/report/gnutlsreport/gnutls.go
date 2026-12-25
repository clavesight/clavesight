// Package gnutlsreport is the part of a machine's report about GnuTLS's settings
// file: the system's, one that a running program was given in its place, and those of images
// and containers.
package gnutlsreport

// Config is a settings file of GnuTLS.
type Config struct {
	Path string `json:"path"`

	// Container names the running container that the programs are in ("Docker
	// container web"), "" for none. Path is then the file's place in it.
	Container string `json:"container,omitempty"`

	// Programs are those that were started with the file; empty for the system's own.
	Programs []string `json:"programs"`

	// Read is false if the file could not be read, when Settings says nothing.
	Read bool `json:"read"`

	// Settings are the lines that decide the TLS versions, groups and cipher suites, in the file's order:
	// "default-priority-string = NORMAL". One that sets a named list is written as
	// programs ask for it: "@SYSTEM = NORMAL".
	Settings []string `json:"settings"`

	// SystemDefault says that GnuTLS uses the list "@SYSTEM" where neither the program
	// nor the file says otherwise, as Red Hat's and Fedora's does. Others use "NORMAL".
	SystemDefault bool `json:"system_default"`
}
