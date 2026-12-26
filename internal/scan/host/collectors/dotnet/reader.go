package dotnet

// This file reads the .NET Framework's TLS settings. .NET Framework
// programs use SChannel, but an old one picks the TLS versions itself, and so
// never uses TLS 1.3, where ML-KEM is (package data/dotnetrules). Two registry values change
// that for every program
// (learn.microsoft.com/dotnet/framework/network-programming/tls):
//
//   - SystemDefaultTlsVersions: 1 lets Windows choose the version; 0 makes
//     the program use the framework's own list. Not set: 1 for programs
//     built for 4.7 or later, 0 for older ones.
//   - SchUseStrongCrypto: 0 allows weak cryptography in connections the
//     program makes. Not set: 1 for programs built for 4.6 or later, 0 for
//     older ones.
//
// Where a value is not set, a switch in the AppContext key can stand in for it, with "true" for
// off (DontEnableSystemDefaultTlsVersions). Only text counts, whatever its capitals.
//
// There is a copy for 64-bit programs and one for 32-bit ones (under
// WOW6432Node), and one for the 3.5 runtime (v2.0.50727), which has no TLS
// 1.3 whatever is set.

import (
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// Settings is what is installed and set.
type Settings struct {
	Version  string // the 4.x version, "" if none
	Has35    bool
	Settings []Setting
}

// Setting is the two values for one runtime and kind of program.
// Each is "1", "0" or "" (not set).
type Setting struct {
	Runtime  string // "v4.0.30319" or "v2.0.50727"
	Programs string // "64-bit" or "32-bit"

	SystemDefaultTLSVersions string
	SchUseStrongCrypto       string

	// The same two as AppContext switches for the whole machine, "1" for on. They count where
	// the value above is not set.
	AppContextSystemDefault string
	AppContextStrongCrypto  string
}

const (
	dotNetSetupKey = `SOFTWARE\Microsoft\NET Framework Setup\NDP`
	dotNetKey      = `SOFTWARE\Microsoft\.NETFramework`
	dotNetKey32    = `SOFTWARE\WOW6432Node\Microsoft\.NETFramework`
)

// dotNetReleases gives the version for the "Release" number, newest first
// (Microsoft's table: that number or higher).
var dotNetReleases = []struct {
	release uint64
	version string
}{
	{533320, "4.8.1"}, {528040, "4.8"}, {461808, "4.7.2"}, {461308, "4.7.1"}, {460798, "4.7"},
	{394802, "4.6.2"}, {394254, "4.6.1"}, {393295, "4.6"}, {378389, "4.5"},
}

// Read reads them. is64 says Windows is 64-bit, with its second set
// of settings for 32-bit programs. It returns nil if there is no .NET
// Framework.
func Read(r sysconfig.Registry, is64 bool) *Settings {
	d := &Settings{Settings: []Setting{}}
	if release, found := r.Integer(dotNetSetupKey+`\v4\Full`, "Release"); found {
		for _, known := range dotNetReleases {
			if release >= known.release {
				d.Version = known.version
				break
			}
		}
	}
	installed, _ := r.Integer(dotNetSetupKey+`\v3.5`, "Install")
	d.Has35 = installed == 1
	if d.Version == "" && !d.Has35 {
		return nil
	}

	views := []struct{ programs, key string }{{"32-bit", dotNetKey}}
	if is64 {
		views = []struct{ programs, key string }{{"64-bit", dotNetKey}, {"32-bit", dotNetKey32}}
	}
	value := func(key, name string) string {
		if v, found := r.Integer(key, name); found {
			return strconv.FormatUint(v, 10)
		}
		return ""
	}
	for _, runtime := range []string{"v4.0.30319", "v2.0.50727"} {
		if (runtime == "v4.0.30319" && d.Version == "") || (runtime == "v2.0.50727" && !d.Has35) {
			continue
		}
		for _, view := range views {
			key := view.key + `\` + runtime
			setting := Setting{Runtime: runtime, Programs: view.programs,
				SystemDefaultTLSVersions: value(key, "SystemDefaultTlsVersions"),
				SchUseStrongCrypto:       value(key, "SchUseStrongCrypto")}
			if runtime == "v4.0.30319" { // the older one has no such switches
				setting.AppContextSystemDefault = appContext(r, view.key, "DontEnableSystemDefaultTlsVersions")
				setting.AppContextStrongCrypto = appContext(r, view.key, "DontEnableSchUseStrongCrypto")
			}
			d.Settings = append(d.Settings, setting)
		}
	}
	return d
}

// appContext reads one of the machine's AppContext switches: "0" for one that says not to do
// something, "1" for one that says to, "" if it is not set.
func appContext(r sysconfig.Registry, key, name string) string {
	texts, found := r.Strings(key+`\AppContext`, "Switch.System.Net."+name)
	if !found || len(texts) != 1 {
		return ""
	}
	return map[string]string{"true": "0", "false": "1"}[strings.ToLower(strings.TrimSpace(texts[0]))]
}
