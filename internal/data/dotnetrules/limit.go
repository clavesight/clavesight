// Package dotnetrules says which programs the .NET Framework's settings keep below
// TLS 1.3: for the framework's own part of the report, and for each program that the
// disk search finds.
//
// Two settings can give a program TLS 1.3, and one is enough:
//
//   - SystemDefaultTlsVersions: Windows chooses the versions. On by default for
//     programs built for 4.7 or later.
//   - SchUseStrongCrypto: the framework's own list without the oldest versions.
//     On by default for programs built for 4.6 or later. The list has TLS 1.3 in
//     it from .NET Framework 4.8 (4.7.2 ends it at TLS 1.2).
//
// Checked with programs built for 4.0 to 4.8 that connected to Clavesight, on
// Windows 10, Server 2019, 2022 and 2028, and with Microsoft's published source
// (AppContextDefaultValues.Defaults.cs). The version a program's .config file
// names (supportedRuntime's sku) changes nothing.
package dotnetrules

import (
	"strconv"
	"strings"
)

// Limit says which programs stay below TLS 1.3.
type Limit int

const (
	NoPrograms    Limit = iota
	BuiltBefore46       // those built for 4.5.2 or older
	BuiltBefore47       // those built for 4.6.2 or older
	AllPrograms
)

// LimitOf gives the limit for an installed 4.x version and the values of its
// two settings: "1", "0" or "" (not set).
func LimitOf(installed, systemDefault, strongCrypto string) Limit {
	listHasTLS13 := !Older(installed, 8) && installed != ""
	switch {
	case systemDefault == "1", listHasTLS13 && strongCrypto == "1":
		return NoPrograms
	case listHasTLS13 && strongCrypto == "":
		return BuiltBefore46
	case systemDefault == "":
		return BuiltBefore47
	}
	return AllPrograms
}

// Covers says whether a program built for this version is within the limit.
func (l Limit) Covers(builtFor string) bool {
	switch l {
	case BuiltBefore46:
		return Older(builtFor, 6)
	case BuiltBefore47:
		return Older(builtFor, 7)
	}
	return l == AllPrograms
}

// Older says whether a .NET Framework version ("4.6.2", "3.5 or older") is
// older than 4.minor. One that cannot be read is not.
func Older(version string, minor int) bool {
	number, _, _ := strings.Cut(version, " ")
	parts := strings.Split(number, ".")
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	its, err2 := strconv.Atoi(parts[1])
	return err1 == nil && err2 == nil && (major < 4 || (major == 4 && its < minor))
}
