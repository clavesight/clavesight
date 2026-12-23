// Package dotnetprog reads .NET Framework programs found by the disk search,
// for one question: can the program use TLS 1.3, where ML-KEM is?
//
// A .NET Framework program uses Windows' SChannel for TLS, but an old one picks
// the TLS versions itself and never uses TLS 1.3, unless the machine's registry
// or the program's own .config file says otherwise (package dotnet, limit.go).
// The program records what it was built for in a TargetFrameworkAttribute, which
// is plain text inside the file, so the program is never run.
//
// What is not seen: a program can set its TLS versions in its own code
// (ServicePointManager.SecurityProtocol), which is not looked at.
//
// Programs of .NET (formerly .NET Core) are left alone. On Windows they use
// SChannel and on Linux the system's OpenSSL (the runtime loads libssl; it
// does not bring a copy, not even a self-contained program), so they follow
// the machine's own settings, which have their own entries in the report.
package dotnetprog

import (
	"bytes"
	"cmp"
	"debug/pe"
	"encoding/binary"
	"os"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/dotnetreport"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/subject/dotnet"
	"github.com/clavesight/clavesight/internal/util/xmltext"
)

// Primitives for the policy.
const (
	// PrimitiveBelowTLS13 is a program that will not use TLS 1.3.
	PrimitiveBelowTLS13 = "DotNet-program-below-TLS-1.3"
)

// AllPrimitives lists the primitives only this package gives, for the policy
// coverage test.
func AllPrimitives() []string { return []string{PrimitiveBelowTLS13} }

// Program is one .NET Framework program.
type Program struct {
	Path    string
	Target  string // the .NET Framework version it was built for: "4.5", or "3.5 or older"
	Runtime string // the runtime it asks for: "v4.0.30319" or "v2.0.50727"

	// Config is the .config file that was read, "" if there is none.
	// SystemDefault and StrongCrypto are what it says in place of the
	// machine's settings: "1" (on), "0" (off) or "" (nothing).
	Config        string
	SystemDefault string
	StrongCrypto  string
}

// maximumSize leaves out files too large to read whole.
const maximumSize = 64 << 20

// Read reads a file that may be a .NET Framework program. found is false for
// anything else (most files): not a managed Windows program, or one of .NET.
func Read(path string) (program Program, found bool) {
	if !isManaged(path) {
		return Program{}, false
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() > maximumSize {
		return Program{}, false
	}
	contents, err := regularfile.ReadLimit(path, maximumSize)
	if err != nil {
		return Program{}, false
	}
	program = Program{Path: path}
	program.Target, program.Runtime = framework(contents)
	if program.Target == "" {
		return Program{}, false // .NET, or a library for either
	}
	program.Config = path + ".config"
	config, err := regularfile.Read(program.Config)
	if err != nil {
		program.Config = ""
		return program, true
	}
	program.SystemDefault, program.StrongCrypto = configSwitches(config)
	return program, true
}

// isManaged says whether the file is a Windows program with a .NET (CLR)
// header, which only the first bytes of the file show.
func isManaged(path string) bool {
	opened, err := regularfile.Open(path)
	if err != nil {
		return false
	}
	defer opened.Close()
	file, err := pe.NewFile(opened)
	if err != nil {
		return false
	}
	if file.Characteristics&pe.IMAGE_FILE_DLL != 0 {
		return false // a program, not a library
	}
	const clrHeader = 14 // the data directory that points at it
	switch header := file.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		return header.NumberOfRvaAndSizes > clrHeader && header.DataDirectory[clrHeader].VirtualAddress != 0
	case *pe.OptionalHeader64:
		return header.NumberOfRvaAndSizes > clrHeader && header.DataDirectory[clrHeader].VirtualAddress != 0
	}
	return false
}

// framework finds what the program was built for and the runtime it asks for.
// The target is "" for a program of .NET, and for a file with neither.
func framework(contents []byte) (target, runtime string) {
	runtime = metadataVersion(contents)
	if i := bytes.Index(contents, []byte(".NETFramework,Version=v")); i >= 0 {
		rest := contents[i+len(".NETFramework,Version=v"):]
		end := 0
		for end < len(rest) && (rest[end] == '.' || (rest[end] >= '0' && rest[end] <= '9')) {
			end++
		}
		return string(rest[:end]), runtime
	}
	if bytes.Contains(contents, []byte(".NETCoreApp,Version=")) || bytes.Contains(contents, []byte(".NETStandard,Version=")) {
		return "", runtime
	}
	// Built without the attribute: before Visual Studio 2010 or for 4.0.
	switch runtime {
	case "v2.0.50727":
		return "3.5 or older", runtime
	case "v4.0.30319":
		return "4.0", runtime
	}
	return "", runtime
}

// metadataVersion reads the runtime version from the program's metadata
// header: "BSJB", four numbers, then the length and text of the version.
func metadataVersion(contents []byte) string {
	i := bytes.Index(contents, []byte("BSJB"))
	if i < 0 || i+16 > len(contents) {
		return ""
	}
	length := int(binary.LittleEndian.Uint32(contents[i+12:]))
	if length <= 0 || length > 64 || i+16+length > len(contents) {
		return ""
	}
	return strings.TrimRight(string(contents[i+16:i+16+length]), "\x00")
}

// configFile is the part of a .config file that matters. (The version named by
// supportedRuntime is only the one that must be installed.)
type configFile struct {
	Runtime struct {
		Overrides struct {
			Value string `xml:"value,attr"`
		} `xml:"AppContextSwitchOverrides"`
	} `xml:"runtime"`
}

// configSwitches reads the two switches of the program's
// AppContextSwitchOverrides ("name=value;name=value") that stand in for the
// machine's settings. Each says "don't", so true means off.
func configSwitches(config []byte) (systemDefault, strongCrypto string) {
	var parsed configFile
	if xmltext.NewDecoder(bytes.NewReader(config)).Decode(&parsed) != nil {
		return "", ""
	}
	for _, pair := range strings.Split(parsed.Runtime.Overrides.Value, ";") {
		name, value, _ := strings.Cut(strings.TrimSpace(pair), "=")
		setting := map[string]string{"true": "0", "false": "1"}[strings.ToLower(strings.TrimSpace(value))]
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "switch.system.net.dontenablesystemdefaulttlsversions":
			systemDefault = setting
		case "switch.system.net.dontenableschusestrongcrypto":
			strongCrypto = setting
		}
	}
	return systemDefault, strongCrypto
}

// StaysBelowTLS13 says whether the program will not use TLS 1.3 with the
// machine's .NET Framework (nil if it is not known), and why. The program's own
// .config goes before the machine's settings. Those can differ for 64-bit and
// 32-bit programs; which of them this one is is not known, so either counts.
//
// Where the machine's settings keep every program below, only the old ones are
// named: the framework has a readiness part of its own for the others.
func (p Program) StaysBelowTLS13(machine *dotnetreport.Framework) (bool, string) {
	installed, settings := "", []dotnetreport.Setting{}
	if machine != nil {
		installed = machine.Version
		for _, s := range machine.Settings {
			if s.Runtime == "v4.0.30319" {
				settings = append(settings, s)
			}
		}
	}
	if len(settings) == 0 {
		settings = []dotnetreport.Setting{{}}
	}
	for _, s := range settings {
		machines := dotnet.LimitOf(installed, s.SystemDefaultTLSVersions, s.SchUseStrongCrypto)
		limit := dotnet.LimitOf(installed, cmp.Or(p.SystemDefault, s.SystemDefaultTLSVersions), cmp.Or(p.StrongCrypto, s.SchUseStrongCrypto))
		switch {
		case !limit.Covers(p.Target):
		case !machines.Covers(p.Target):
			return true, "its .config switches TLS 1.3 off"
		case !dotnet.Older(p.Target, 7):
		case installed == "" || dotnet.Older(installed, 8):
			return true, "built for .NET Framework " + p.Target + ", and `SystemDefaultTlsVersions` is not 1"
		default:
			return true, "built for .NET Framework " + p.Target + ", and neither `SystemDefaultTlsVersions` nor `SchUseStrongCrypto` is 1"
		}
	}
	return false, ""
}
