package winhttp

// This file reads WinHTTP's DefaultSecureProtocols. WinHTTP is the
// Windows library that many installers, updaters, services and PowerShell
// scripts use for HTTPS. By default it lets Windows choose the TLS
// versions; if this value is set, it limits them to the ones listed, and a
// list without TLS 1.3 means those programs never reach ML-KEM, whatever
// SChannel allows. (learn.microsoft.com/windows/win32/winhttp/
// winhttp-option-flags: WINHTTP_OPTION_SECURE_PROTOCOLS)
//
// A copy under WOW6432Node is for 32-bit programs.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

const (
	winHTTPKey   = `SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp`
	winHTTPKey32 = `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp`
)

// Setting is a DefaultSecureProtocols value that is set.
type Setting struct {
	Programs  string // "64-bit" or "32-bit"
	Protocols uint64 // the value: one bit for each protocol allowed
}

// winHTTPProtocols are the bits of the value, with the names Microsoft
// gives the protocols.
var winHTTPProtocols = []struct {
	bit  uint64
	name string
}{
	{0x8, "SSL 2.0"}, {0x20, "SSL 3.0"}, {0x80, "TLS 1.0"},
	{0x200, "TLS 1.1"}, {0x800, "TLS 1.2"}, {0x2000, "TLS 1.3"},
}

// Versions names the protocols the value allows.
func (s Setting) Versions() []string {
	names := []string{}
	for _, p := range winHTTPProtocols {
		if s.Protocols&p.bit != 0 {
			names = append(names, p.name)
		}
	}
	return names
}

// AllowsTLS13 says whether the value lets WinHTTP programs use TLS 1.3.
func (s Setting) AllowsTLS13() bool {
	return s.Protocols&0x2000 != 0
}

// String is the value in words, for a report.
func (s Setting) String() string {
	return strings.Join(s.Versions(), ", ")
}

// Read reads the value for 64-bit and, on 64-bit Windows, 32-bit
// programs. Only those that are set are returned: not set, or 0, means
// Windows chooses.
func Read(r sysconfig.Registry, is64 bool) []Setting {
	views := []struct{ programs, key string }{{"32-bit", winHTTPKey}}
	if is64 {
		views = []struct{ programs, key string }{{"64-bit", winHTTPKey}, {"32-bit", winHTTPKey32}}
	}
	settings := []Setting{}
	for _, view := range views {
		if value, found := r.Integer(view.key, "DefaultSecureProtocols"); found && value != 0 {
			settings = append(settings, Setting{Programs: view.programs, Protocols: value})
		}
	}
	return settings
}
