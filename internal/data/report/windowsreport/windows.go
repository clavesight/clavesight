// Package windowsreport is the part of a machine's report about Windows' own
// cryptography: what SChannel and WinHTTP allow, and what CNG offers.
package windowsreport

import "strconv"

// The software's name among the parts of the machine's readiness
// (hostreport.PQPart.Name), which other checks look for.
const NameSChannel = "Windows SChannel"

// WinHTTPSetting is a DefaultSecureProtocols value that is set: it limits
// the TLS versions of the programs that use WinHTTP (scan/host/collectors/winhttp).
type WinHTTPSetting struct {
	Programs    string   `json:"programs"`  // "64-bit" or "32-bit"
	Protocols   []string `json:"protocols"` // the versions it allows
	AllowsTLS13 bool     `json:"allows_tls_1_3"`
}

// SChannel is what Windows' own TLS (SChannel) allows: the settings every
// Windows program that uses the system's TLS gets (IIS, Remote Desktop,
// SQL Server, .NET, PowerShell and many more). Names are the network
// scan's, so they can be compared with what a server offers; WindowsName
// gives Windows' own name where it differs.
type SChannel struct {
	// WindowsBuild is the build number Windows' defaults were taken for.
	WindowsBuild int `json:"windows_build"`
	// DLL is SChannel's file, which the programs using it load.
	DLL string `json:"dll,omitempty"`

	// Protocols lists each version twice: for programs acting as a server
	// and as a client.
	Protocols []SChannelEntry `json:"protocols"`

	// The lists, in Windows' order of preference, and where each came from
	// ("group policy", "Windows' own list" or "Windows' built-in default").
	CipherSuites         []SChannelEntry `json:"cipher_suites"`
	CipherSuitesFrom     string          `json:"cipher_suites_from"`
	Groups               []SChannelEntry `json:"groups"`
	GroupsFrom           string          `json:"groups_from"`
	SignatureSchemes     []SChannelEntry `json:"signature_schemes"`
	SignatureSchemesFrom string          `json:"signature_schemes_from"`

	// KeySizes are the smallest Diffie-Hellman and RSA keys accepted.
	KeySizes []SChannelKeySize `json:"key_sizes"`

	// OtherSettings are SChannel registry values shown but not applied to
	// the lists (the Hashes switches), and RegistryKeys the keys read.
	OtherSettings []string `json:"other_settings"`
	RegistryKeys  []string `json:"registry_keys"`
}

// SChannelEntry is one protocol version, cipher suite, group or
// signature scheme.
type SChannelEntry struct {
	Name        string `json:"name"`
	WindowsName string `json:"windows_name,omitempty"`
	Side        string `json:"side,omitempty"` // protocols: "server" or "client"

	// Status is "enabled", "disabled", "only if an application asks for
	// it" or "not supported by this Windows"; Setting says what decided
	// it.
	Status  string `json:"status"`
	Setting string `json:"setting"`

	Primitives []string `json:"primitives"`
}

// SChannelKeySize is a smallest key size SChannel accepts. It is
// classified only when suites that use it are on.
type SChannelKeySize struct {
	Name       string   `json:"name"` // "Diffie-Hellman, as a client"
	Bits       int      `json:"bits"`
	Setting    string   `json:"setting"`
	Primitives []string `json:"primitives"`
}

// Crypto describes Windows' own cryptography.
type Crypto struct {
	// SystemFiles are Windows' cryptography files (CNG, SChannel,
	// CryptoAPI) with their versions.
	SystemFiles []File `json:"system_files"`

	// CNGAlgorithms are the public-key algorithms CNG offers, as CNG
	// names them.
	CNGAlgorithms []CNGAlgorithm `json:"cng_algorithms"`
}

// File is one of Windows' cryptography files.
type File struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
	Role        string `json:"role"`
}

// CNGAlgorithm is one public-key algorithm CNG offers.
type CNGAlgorithm struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// Status values for an SChannel protocol version, cipher suite, group or
// signature scheme.
const (
	StatusEnabled      = "enabled"
	StatusDisabled     = "disabled"
	StatusOnRequest    = "only if an application asks for it"
	StatusNotSupported = "not supported by this Windows"
)

// The names the policy's verdicts use for these (judgement.Item.Part), and in
// each comment what the item is.
const (
	PartWindowsCrypto = "windows_crypto" // the machine has one
	// SChannel's protocol versions are per side: ProtocolSideItem.
	PartSChannelProtocol = "schannel_protocol"
	PartSChannelSuite    = "schannel_cipher_suite"     // the entry's name
	PartSChannelGroup    = "schannel_group"            // the entry's name
	PartSChannelScheme   = "schannel_signature_scheme" // the entry's name
	PartSChannelKeySize  = "schannel_key_size"         // KeySizeItem
)

// ProtocolSideItem is an SChannel protocol version for one side.
func ProtocolSideItem(name, side string) string { return name + " (" + side + ")" }

// KeySizeItem is an SChannel minimum key size, as judged.
func KeySizeItem(name string, bits int) string { return name + " " + strconv.Itoa(bits) }
