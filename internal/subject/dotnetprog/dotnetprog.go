// Package dotnetprog reads .NET Framework programs found by the disk search,
// for one question: can the program use TLS 1.3, where ML-KEM is?
//
// A .NET Framework program uses Windows' SChannel for TLS, but one built for
// 4.6.2 or older picks the TLS versions itself and never uses TLS 1.3, unless
// the machine's registry value SystemDefaultTlsVersions is 1 (package
// sysconfig reads it), or the program's own .config file says so. The
// program records what it was built for in a TargetFrameworkAttribute, which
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
	"debug/pe"
	"encoding/binary"
	"encoding/xml"
	"os"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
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
	// ConfigSwitch is what it says about the system's TLS versions:
	// "on" (use them), "off" (do not) or "" (nothing).
	Config       string
	ConfigSwitch string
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
	if sku := configTarget(config); sku != "" {
		program.Target = sku
	}
	program.ConfigSwitch = configSwitch(config)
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

// Old says whether a program built for this version stays below TLS 1.3 when
// the machine's registry does not say SystemDefaultTlsVersions is 1: it is
// built for 4.6.2 or older.
func Old(target string) bool {
	if target == "3.5 or older" {
		return true
	}
	parts := strings.Split(target, ".")
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return major < 4 || (major == 4 && minor < 7)
}

// The parts of a .config file that matter.
type configFile struct {
	Startup struct {
		Runtimes []struct {
			SKU string `xml:"sku,attr"`
		} `xml:"supportedRuntime"`
	} `xml:"startup"`
	Runtime struct {
		Overrides struct {
			Value string `xml:"value,attr"`
		} `xml:"AppContextSwitchOverrides"`
	} `xml:"runtime"`
}

// configTarget gives the framework version a .config file asks for, from
// supportedRuntime's sku=".NETFramework,Version=v4.5".
func configTarget(config []byte) string {
	var parsed configFile
	if xml.Unmarshal(config, &parsed) != nil {
		return ""
	}
	for _, r := range parsed.Startup.Runtimes {
		if _, version, ok := strings.Cut(r.SKU, "Version=v"); ok {
			return version
		}
	}
	return ""
}

// configSwitch reads the switch Switch.System.Net.DontEnableSystemDefaultTlsVersions
// from the program's AppContextSwitchOverrides ("name=value;name=value"):
// true means the program does not use the system's TLS versions.
func configSwitch(config []byte) string {
	var parsed configFile
	if xml.Unmarshal(config, &parsed) != nil {
		return ""
	}
	for _, pair := range strings.Split(parsed.Runtime.Overrides.Value, ";") {
		name, value, _ := strings.Cut(strings.TrimSpace(pair), "=")
		if strings.EqualFold(name, "Switch.System.Net.DontEnableSystemDefaultTlsVersions") {
			switch strings.ToLower(strings.TrimSpace(value)) {
			case "true":
				return "off"
			case "false":
				return "on"
			}
		}
	}
	return ""
}

// StaysBelowTLS13 says whether the program will not use TLS 1.3, given
// whether the machine's registry sets SystemDefaultTlsVersions to 1 for it.
// The program's own .config decides first; then what it was built for.
func (p Program) StaysBelowTLS13(registryOn bool) (bool, string) {
	switch {
	case p.ConfigSwitch == "off":
		return true, "its .config sets DontEnableSystemDefaultTlsVersions to true"
	case p.ConfigSwitch == "on":
		return false, ""
	case registryOn:
		return false, ""
	case Old(p.Target):
		return true, "built for .NET Framework " + p.Target + ", and `SystemDefaultTlsVersions` is not 1"
	}
	return false, ""
}
