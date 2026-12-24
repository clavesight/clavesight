// Package dotnetreport is the part of a machine's report about the .NET
// Framework: its TLS settings, and the programs that have settings of their
// own.
package dotnetreport

// Framework is the installed .NET Framework and the registry values
// that decide the TLS its older programs use (scan/host/collectors/dotnet).
type Framework struct {
	Version   string    `json:"version,omitempty"` // the 4.x version
	Version35 bool      `json:"has_3_5"`
	Settings  []Setting `json:"settings"`
}

// Program is a .NET Framework program, found by the disk search (see
// package subject/dotnetprog), that will not use TLS 1.3 and so not ML-KEM:
// programs that can are not listed.
type Program struct {
	Path   string `json:"path"`
	Target string `json:"built_for"` // the .NET Framework version, "4.5"
	Config string `json:"config,omitempty"`
	Why    string `json:"why"`

	Primitives []string `json:"primitives"`
}

// Setting is the values for one runtime and kind of program: "1",
// "0" or "" (not set).
type Setting struct {
	Runtime                  string `json:"runtime"`
	Programs                 string `json:"programs"`
	SystemDefaultTLSVersions string `json:"system_default_tls_versions"`
	SchUseStrongCrypto       string `json:"sch_use_strong_crypto"`
}

// The names the policy's verdicts use for these (judgement.Item.Part), and in
// each comment what the item is.
const (
	PartDotNetProgram = "dotnet_program" // Program.Path
)

// ProgramItem names a .NET Framework program in the findings.
func ProgramItem(d Program) string {
	return ".NET Framework program " + d.Path + " (" + d.Why + ")"
}
