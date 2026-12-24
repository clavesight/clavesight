// Package goreport is the part of a machine's report about programs written
// in Go, which have their TLS built in.
package goreport

import (
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

// Program is a program written in Go, found by the disk search (see
// package scan/host/collectors/goprog). Its TLS is built in, so the system's settings do
// not apply to it.
type Program struct {
	Path string `json:"path"`
	// OtherPaths are further names of the same file (see softwarereport.Library.OtherPaths).
	OtherPaths []string `json:"other_paths"`
	GoVersion  string   `json:"go_version"`
	MainModule string   `json:"main_module,omitempty"`
	Version    string   `json:"version,omitempty"`

	Package *softwarereport.Package `json:"package"`

	// UsesTLS says whether crypto/tls is built in. The checks and the
	// classification are only given if it is.
	UsesTLS bool `json:"uses_crypto_tls"`

	// DefaultGODEBUG is the GODEBUG default recorded in the program,
	// which can bring back older behaviour.
	DefaultGODEBUG string `json:"default_godebug,omitempty"`

	// FIPSModule is the version of Go's own FIPS 140-3 module it was built
	// with ("v1.0.0"), and BoringCrypto true for a build with the older FIPS
	// 140-2 module.
	FIPSModule   string `json:"fips_module,omitempty"`
	BoringCrypto bool   `json:"boring_crypto"`

	// OpenSSL says that Red Hat's Go built it to use the system's OpenSSL, as
	// it did up to Go 1.26. Such a program follows the machine's FIPS mode.
	OpenSSL bool `json:"uses_openssl"`

	// RunningGODEBUG lists the GODEBUG settings that running copies of the
	// program have in their environment, one entry for each different
	// setting. They replace the defaults when it runs. RunningWithout is true
	// if some running copy has none. Only set when the scan could read them
	// (on Linux, FreeBSD and Windows; another user's needs root or
	// administrator rights).
	RunningGODEBUG []string `json:"running_godebug"`
	RunningWithout bool     `json:"running_without_godebug"`

	// RunningFIPS says what GOLANG_FIPS does to the running copies of a program
	// with OpenSSL set: one of the words below for each different way.
	RunningFIPS []string `json:"running_golang_fips"`

	// ContainerCopies are the different ways it runs in containers, with their
	// names, so that a reader can be told which one to change. Their settings are
	// in the lists above too. Empty if no container was seen running it.
	ContainerCopies []ContainerCopy `json:"container_copies"`

	// RunningUnchecked says why the GODEBUG setting of some running copy
	// may not have been seen (one of the words below), so that what is said
	// here may not be what that copy does. Empty if every copy was looked
	// at, and for a program that does not use TLS.
	RunningUnchecked string `json:"running_godebug_unchecked,omitempty"`

	CryptoModules []string `json:"crypto_modules"`

	// Capabilities, Primitives and Checks say what the program does as it is
	// run, and by default if no running copy was seen; where copies run with
	// different settings, the weaker answer. They are worked out from the
	// facts above, as a library's are. The checks are older TLS behaviours.
	Capabilities []string              `json:"-"`
	Primitives   []string              `json:"-"`
	Checks       []settingreport.Check `json:"-"`
}

// ContainerCopy is a program running in a container.
type ContainerCopy struct {
	Container  string `json:"container"`             // "Docker container web"
	GODEBUG    string `json:"godebug,omitempty"`     // as in RunningGODEBUG; "" if it has none
	GolangFIPS string `json:"golang_fips,omitempty"` // as in RunningFIPS; "" if it does not matter
}

// Why the GODEBUG settings of running copies were not all seen
// (Program.RunningUnchecked).
const (
	UncheckedSystem    = "not-supported"     // Clavesight does not read them on this system
	UncheckedNoList    = "not-listed"        // the running programs could not be listed
	UncheckedContainer = "container"         // a copy in a container could not be looked at
	UncheckedRights    = "not-administrator" // the scan was not run as root or administrator
	UncheckedUnread    = "not-readable"      // some running programs could not be read
)

// What GOLANG_FIPS does to a running copy (Program.RunningFIPS).
const (
	FIPSOn      = "on"      // it is 1: FIPS mode, whatever the machine is in
	FIPSOff     = "off"     // it is anything else, even empty: no FIPS mode
	FIPSMachine = "not-set" // the copy follows the machine
)

// The names the policy's verdicts use for these (judgement.Item.Part), and in
// each comment what the item is.
const (
	PartGoProgram = "go_program" // Program.Path
	PartGoCheck   = "go_check"   // settingreport.CheckItem(Program.Path, check name)
)

// ProgramItem names a Go program in the findings.
func ProgramItem(g Program) string {
	return "Go program " + g.Path + " (" + g.GoVersion + ")"
}
