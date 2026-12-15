package sysconfig

// This file works out the settings of SChannel, Windows' own TLS. Windows
// programs that use the system's TLS (IIS, Remote Desktop, SQL Server,
// PowerShell, curl.exe, .NET, Exchange, Active Directory's LDAPS and many
// more) all get what SChannel allows, so its settings matter as much as a
// Linux machine's crypto policy.
//
// Everything is in the registry:
//
//   - which TLS versions are on, for programs acting as a server and as a
//     client: SCHANNEL\Protocols\<version>\Server and \Client, values
//     Enabled and DisabledByDefault. A version with no setting has
//     Windows' default for that Windows build (protocolDefaults below);
//   - the cipher suites, in order: group policy ("SSL Cipher Suite
//     Order"), or else Windows' own list in
//     Cryptography\Configuration\Local\SSL\00010002, value Functions;
//   - the key exchange groups ("ECC Curve Order"), the same way, value
//     EccCurves;
//   - the signature schemes: ...\Local\SSL\00010003, value Functions;
//   - older switches that still take suites away: SCHANNEL\Ciphers\<cipher>
//     and SCHANNEL\KeyExchangeAlgorithms\<method>, value Enabled = 0;
//   - the smallest Diffie-Hellman and RSA keys accepted:
//     SCHANNEL\KeyExchangeAlgorithms\Diffie-Hellman and \PKCS, values
//     ClientMinKeyBitLength and ServerMinKeyBitLength.
//
// The reading itself is in schannel_windows.go. This file only works
// from the values read, through the Registry interface, so it is tested
// on any system with made-up values.
//
// The results are Windows' names and facts; the host scan turns the names
// into the network scan's names and the policy classifies them.
// Microsoft's published defaults were checked against a network scan of
// the Remote Desktop port (which uses SChannel) of Windows Server 2025.

import (
	"fmt"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"strings"
)

// Registry is the part of the Windows registry this file reads, under
// HKEY_LOCAL_MACHINE. Keys are written as in regedit, with backslashes.
type Registry interface {
	// Integer reads a DWORD or QWORD value.
	Integer(key, name string) (value uint64, found bool)
	// Strings reads a REG_MULTI_SZ value, or a REG_SZ value as a
	// comma-separated list (as group policy writes the cipher suite
	// order).
	Strings(key, name string) (values []string, found bool)
	// SubKeys lists the keys directly under a key.
	SubKeys(key string) []string
}

// The registry keys read.
const (
	schannelKey        = `SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL`
	localSSLKey        = `SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL`
	policySSLKey       = `SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL`
	cipherSuiteSubKey  = `00010002` // NCRYPT_SCHANNEL_INTERFACE: suites and groups
	signatureSubKey    = `00010003` // NCRYPT_SCHANNEL_SIGNATURE_INTERFACE
	windowsFIPSKey     = `SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy`
	schannelPolicyName = "group policy"
)

// Status values for a protocol version, cipher suite, group or signature
// scheme.
const (
	StatusEnabled      = hostreport.StatusEnabled
	StatusDisabled     = hostreport.StatusDisabled
	StatusOnRequest    = hostreport.StatusOnRequest
	StatusNotSupported = hostreport.StatusNotSupported
)

// SChannel is what SChannel allows on this machine.
type SChannel struct {
	// Build is the Windows build number the defaults were taken for.
	Build int

	// Protocols lists each version for each side ("server", "client").
	Protocols []SChannelSetting

	// CipherSuites, Groups and SignatureSchemes are in Windows' order of
	// preference. Each *From says where the list came from: "group
	// policy", "Windows' own list" or "Windows' built-in default".
	CipherSuites         []SChannelSetting
	CipherSuitesFrom     string
	Groups               []SChannelSetting
	GroupsFrom           string
	SignatureSchemes     []SChannelSetting
	SignatureSchemesFrom string

	// KeySizes are the smallest Diffie-Hellman and RSA keys accepted.
	KeySizes []SChannelKeySize

	// OtherSettings lists, as found, SCHANNEL registry values that are
	// shown but not applied to the lists above (Hashes switches other
	// than MD5, SHA, SHA256 and SHA384).
	OtherSettings []string

	// Keys are the registry keys read.
	Keys []string
}

// SChannelSetting is one protocol version, cipher suite, group or
// signature scheme.
type SChannelSetting struct {
	Name   string // Windows' name: "TLS 1.2", "TLS_AES_256_GCM_SHA384", "curve25519"
	Side   string // protocols only: "server" or "client"
	Status string // one of the Status values
	// Setting says what decided the status: "Enabled=0 in
	// SCHANNEL\Protocols\TLS 1.0\Server", or "Windows default (build
	// 26100)".
	Setting string
	// Primitives, for protocol versions only (the other names are looked
	// up by the host scan).
	Primitives []string
}

// SChannelKeySize is a smallest key size SChannel accepts.
type SChannelKeySize struct {
	Name    string // "Diffie-Hellman, as a client"
	Bits    int
	Setting string // "ClientMinKeyBitLength=2048 in ...", or "Windows default"
}

// protocolInfo is one SChannel protocol version and its defaults.
type protocolInfo struct {
	name       string // as in the registry: "TLS 1.2"
	primitives []string
	// defaultStatus gives the status with nothing in the registry, for a
	// Windows build and side.
	defaultStatus func(build int, side string) string
}

// Windows builds that changed the defaults.
const (
	buildWindows8       = 9200  // Windows 8, Server 2012
	buildWindows10v1607 = 14393 // Windows 10 1607, Server 2016: SSL 2.0 removed, SSL 3.0 off
	buildServer2022     = 20348 // Server 2022 (and Windows 11, 22000): TLS 1.3

	// buildTLS10Off is the lowest build seen with TLS 1.0 and 1.1 off by
	// default: the Windows Server 2028 preview, 29706 (network scan of its
	// Remote Desktop port refused both, and its TLS clients offered neither).
	// Windows 11 26H2 (26300) still has them on. Microsoft gives no build
	// number, so a build between the two is a guess: check one when you meet it.
	buildTLS10Off = 29706
)

// protocolDefaults are SChannel's versions, from Microsoft's "Protocols in
// TLS/SSL (Schannel SSP)" page. Microsoft has said TLS 1.0 and 1.1 will be
// turned off by default in future Windows releases; they are still on in
// Windows Server 2025, Windows 11 24H2 and 26H2 (checked by network scans of
// Server 2025 build 26100.33650 and Windows 11 build 26300), and off in the
// Windows Server 2028 preview (build 29706): see buildTLS10Off.
var protocolDefaults = []protocolInfo{
	{"SSL 2.0", []string{"SSL-2.0"}, func(build int, side string) string {
		switch {
		case build >= buildWindows10v1607:
			return StatusNotSupported
		case build < buildWindows8 && side == "server":
			return StatusEnabled // Windows 7 and Server 2008 R2
		}
		return StatusDisabled
	}},
	{"SSL 3.0", []string{"SSL-3.0"}, func(build int, side string) string {
		if build >= buildWindows10v1607 {
			return StatusDisabled
		}
		return StatusEnabled
	}},
	{"TLS 1.0", []string{"TLS-1.0"}, func(build int, side string) string {
		if build >= buildTLS10Off {
			return StatusDisabled
		}
		return StatusEnabled
	}},
	{"TLS 1.1", []string{"TLS-1.1"}, func(build int, side string) string {
		if build < buildWindows8 || build >= buildTLS10Off {
			return StatusDisabled // Windows 7 and Server 2008 R2 needed a setting; the newest builds turn it off
		}
		return StatusEnabled
	}},
	{"TLS 1.2", []string{"TLS-1.2"}, func(build int, side string) string {
		if build < buildWindows8 {
			return StatusDisabled
		}
		return StatusEnabled
	}},
	{"TLS 1.3", []string{"TLS-1.3"}, func(build int, side string) string {
		if build < buildServer2022 {
			return StatusNotSupported
		}
		return StatusEnabled
	}},
	{"DTLS 1.0", []string{"DTLS-1.0"}, func(build int, side string) string { return StatusEnabled }},
	{"DTLS 1.2", []string{"DTLS-1.2"}, func(build int, side string) string {
		if build < buildWindows10v1607 {
			return StatusNotSupported
		}
		return StatusEnabled
	}},
}

// AllPrimitives lists the primitives only this package gives (the others
// are the TLS scan's), for the policy coverage test: SChannel's, and
// OpenSSH's (opensshrules.go).
func AllPrimitives() []string {
	return []string{"SSL-2.0", "DTLS-1.0", "DTLS-1.2",
		PrimitiveSSHServerPQ, PrimitiveSSHServerNoPQ, PrimitiveSSHClientPQ, PrimitiveSSHClientNoPQ}
}

// defaultGroups are Windows' groups when nothing is set (Windows 10 1709
// and later; checked on Server 2025).
var defaultGroups = []string{"curve25519", "NistP256", "NistP384"}

// legacySwitches are the older SCHANNEL\Ciphers,
// SCHANNEL\KeyExchangeAlgorithms and SCHANNEL\Hashes keys: a key with
// Enabled = 0 takes away every cipher suite whose name contains one of
// the texts, or ends with one of the endings. (IIS Crypto and many
// hardening guides still set these, and SChannel still obeys them.)
//
// The Hashes keys were checked on Windows Server 2025: Hashes\SHA took
// away the suites ending in _SHA (HMAC-SHA-1), and Hashes\SHA256 every
// suite ending in _SHA256 (GCM ones and TLS 1.3's TLS_AES_128_GCM_SHA256
// too), but neither took away a signature scheme (rsa_pkcs1_sha1 and
// rsa_pkcs1_sha256 stayed). Hashes\MD5 and Hashes\SHA384 are taken to
// work the same way. Hashes\SHA512 (no suite ends in _SHA512) is only
// shown.
var legacySwitches = []struct {
	key     string   // under SCHANNEL
	texts   []string // parts of suite names it covers
	endings []string // or endings of suite names
}{
	{`Ciphers\NULL`, []string{"_WITH_NULL_"}, nil},
	{`Ciphers\DES 56/56`, []string{"_WITH_DES_CBC_"}, nil},
	{`Ciphers\RC2 40/128`, []string{"_RC2_CBC_40_"}, nil},
	{`Ciphers\RC2 56/128`, []string{"_RC2_CBC_56_"}, nil},
	{`Ciphers\RC2 128/128`, []string{"_RC2_CBC_128_"}, nil},
	{`Ciphers\RC4 40/128`, []string{"_RC4_40_"}, nil},
	{`Ciphers\RC4 56/128`, []string{"_RC4_56_"}, nil},
	{`Ciphers\RC4 64/128`, []string{"_RC4_64_"}, nil},
	{`Ciphers\RC4 128/128`, []string{"_RC4_128_"}, nil},
	{`Ciphers\Triple DES 168`, []string{"_3DES_EDE_"}, nil},
	{`Ciphers\AES 128/128`, []string{"_AES_128_"}, nil},
	{`Ciphers\AES 256/256`, []string{"_AES_256_"}, nil},
	{`KeyExchangeAlgorithms\Diffie-Hellman`, []string{"TLS_DHE_"}, nil},
	{`KeyExchangeAlgorithms\ECDH`, []string{"TLS_ECDHE_"}, nil},
	{`KeyExchangeAlgorithms\PKCS`, []string{"TLS_RSA_"}, nil},
	{`Hashes\MD5`, nil, []string{"_MD5"}},
	{`Hashes\SHA`, nil, []string{"_SHA"}},
	{`Hashes\SHA256`, nil, []string{"_SHA256"}},
	{`Hashes\SHA384`, nil, []string{"_SHA384"}},
}

// appliedHashes are the Hashes keys applied through legacySwitches; the
// others are only shown.
var appliedHashes = map[string]bool{"MD5": true, "SHA": true, "SHA256": true, "SHA384": true}

// ReadSChannel works out SChannel's settings from the registry, for a
// Windows build (from the version, "26100.33650" gives 26100).
func ReadSChannel(registry Registry, build int) *SChannel {
	s := &SChannel{
		Build: build, Protocols: []SChannelSetting{}, CipherSuites: []SChannelSetting{},
		Groups: []SChannelSetting{}, SignatureSchemes: []SChannelSetting{},
		KeySizes: []SChannelKeySize{}, OtherSettings: []string{},
		Keys: []string{schannelKey, localSSLKey, policySSLKey},
	}
	defaultText := fmt.Sprintf("Windows default (build %d)", build)

	// Protocol versions.
	for _, protocol := range protocolDefaults {
		for _, side := range []string{"server", "client"} {
			key := schannelKey + `\Protocols\` + protocol.name + `\` + strings.ToUpper(side[:1]) + side[1:]
			setting := SChannelSetting{Name: protocol.name, Side: side, Primitives: protocol.primitives,
				Status: protocol.defaultStatus(build, side), Setting: defaultText}
			enabled, enabledSet := registry.Integer(key, "Enabled")
			disabledByDefault, dbdSet := registry.Integer(key, "DisabledByDefault")
			switch {
			case setting.Status == StatusNotSupported:
				if enabledSet || dbdSet {
					setting.Setting = "set in " + key + ", but this Windows does not have it"
				}
			case enabledSet && enabled == 0:
				setting.Status, setting.Setting = StatusDisabled, "Enabled=0 in "+key
			case dbdSet && disabledByDefault != 0:
				// Off unless a program asks for this version by name.
				setting.Status, setting.Setting = StatusOnRequest, "DisabledByDefault=1 in "+key
			case enabledSet:
				setting.Status, setting.Setting = StatusEnabled, "Enabled=1 in "+key
			}
			s.Protocols = append(s.Protocols, setting)
		}
	}

	// Cipher suites, groups and signature schemes: group policy first,
	// then Windows' own list.
	var suites, groups []string
	suites, s.CipherSuitesFrom = firstList(registry, "Functions",
		policySSLKey+`\`+cipherSuiteSubKey, localSSLKey+`\`+cipherSuiteSubKey)
	groups, s.GroupsFrom = firstList(registry, "EccCurves",
		policySSLKey+`\`+cipherSuiteSubKey, localSSLKey+`\`+cipherSuiteSubKey)
	if s.GroupsFrom == "" {
		groups, s.GroupsFrom = defaultGroups, "Windows' built-in default"
	}
	signatures, signaturesFrom := firstList(registry, "Functions", localSSLKey+`\`+signatureSubKey)
	s.SignatureSchemesFrom = signaturesFrom
	if s.CipherSuitesFrom == "" {
		s.CipherSuitesFrom = "not in the registry: Windows' built-in default, not listed"
	}
	if s.SignatureSchemesFrom == "" {
		s.SignatureSchemesFrom = "not in the registry: Windows' built-in default, not listed"
	}

	// Older switches that take suites away.
	type switchOff struct {
		text    string
		atEnd   bool // the name must end with text, not just contain it
		setting string
	}
	switchedOff := []switchOff{} // in the table's order, so the first match is always the one shown
	for _, sw := range legacySwitches {
		key := schannelKey + `\` + sw.key
		if enabled, set := registry.Integer(key, "Enabled"); set && enabled == 0 {
			for _, text := range sw.texts {
				switchedOff = append(switchedOff, switchOff{text, false, "Enabled=0 in " + key})
			}
			for _, ending := range sw.endings {
				switchedOff = append(switchedOff, switchOff{ending, true, "Enabled=0 in " + key})
			}
		}
	}
	for _, name := range suites {
		setting := SChannelSetting{Name: name, Status: StatusEnabled, Setting: "in the list (" + s.CipherSuitesFrom + ")"}
		upper := strings.ToUpper(name)
		switch {
		case strings.Contains(upper, "_NULL_") || strings.HasPrefix(upper, "TLS_PSK_"):
			// Microsoft: NULL and PSK suites are used only when a
			// program asks for them.
			setting.Status = StatusOnRequest
		}
		for _, off := range switchedOff {
			if (off.atEnd && strings.HasSuffix(withoutCurve(upper), off.text)) || (!off.atEnd && strings.Contains(upper, off.text)) {
				setting.Status, setting.Setting = StatusDisabled, off.setting
				break
			}
		}
		s.CipherSuites = append(s.CipherSuites, setting)
	}
	// In FIPS mode SChannel leaves out curve25519, which is not FIPS
	// approved, even though the list names it. Checked on Windows Server
	// 2025: x25519 went from TLS 1.2 and 1.3; versions and suites stayed.
	fipsOn := WindowsFIPS(registry) == FIPSOn
	for _, name := range groups {
		setting := SChannelSetting{Name: name, Status: StatusEnabled, Setting: "in the list (" + s.GroupsFrom + ")"}
		if fipsOn && strings.EqualFold(name, "curve25519") {
			setting.Status = StatusDisabled
			setting.Setting = "not FIPS approved: left out because Enabled=1 in " + windowsFIPSKey
		}
		s.Groups = append(s.Groups, setting)
	}
	for _, name := range signatures {
		s.SignatureSchemes = append(s.SignatureSchemes, SChannelSetting{Name: name, Status: StatusEnabled, Setting: "in the list (" + s.SignatureSchemesFrom + ")"})
	}

	// Smallest key sizes. Defaults from Microsoft's "TLS registry
	// settings" page: 1024 bits for a client; a Windows 10 or later
	// server uses 2048-bit Diffie-Hellman.
	sizes := []struct {
		name, subKey, value string
		defaultBits         int
	}{
		{"Diffie-Hellman, as a client", "Diffie-Hellman", "ClientMinKeyBitLength", 1024},
		{"Diffie-Hellman, as a server", "Diffie-Hellman", "ServerMinKeyBitLength", 2048},
		{"RSA key exchange, as a client", "PKCS", "ClientMinKeyBitLength", 1024},
	}
	for _, size := range sizes {
		key := schannelKey + `\KeyExchangeAlgorithms\` + size.subKey
		keySize := SChannelKeySize{Name: size.name, Bits: size.defaultBits, Setting: "Windows default"}
		if bits, set := registry.Integer(key, size.value); set && bits > 0 {
			keySize.Bits, keySize.Setting = int(bits), fmt.Sprintf("%s=%d in %s", size.value, bits, key)
		}
		s.KeySizes = append(s.KeySizes, keySize)
	}

	// The other Hashes switches: shown, not applied.
	for _, hash := range registry.SubKeys(schannelKey + `\Hashes`) {
		if appliedHashes[strings.ToUpper(hash)] {
			continue
		}
		key := schannelKey + `\Hashes\` + hash
		if enabled, set := registry.Integer(key, "Enabled"); set {
			s.OtherSettings = append(s.OtherSettings, fmt.Sprintf("Enabled=%d in %s", enabled, key))
		}
	}
	return s
}

// withoutCurve removes the curve that older Windows adds to some suite
// names ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA_P256"), so their real ending
// can be checked.
func withoutCurve(name string) string {
	for _, curve := range []string{"_P256", "_P384", "_P521"} {
		name = strings.TrimSuffix(name, curve)
	}
	return name
}

// firstList reads a list value from the first key that has it, and says
// where it came from. from is "" if no key has it.
func firstList(registry Registry, name string, keys ...string) (list []string, from string) {
	for _, key := range keys {
		values, found := registry.Strings(key, name)
		if !found {
			continue
		}
		list = []string{}
		for _, value := range values {
			if value = strings.TrimSpace(value); value != "" {
				list = append(list, value)
			}
		}
		if strings.HasPrefix(key, policySSLKey) {
			return list, schannelPolicyName
		}
		return list, "Windows' own list"
	}
	return nil, ""
}

// WindowsFIPS reads Windows' FIPS mode switch ("System cryptography: Use
// FIPS compliant algorithms"): FIPSOn or FIPSOff (not set means off).
func WindowsFIPS(registry Registry) string {
	enabled, found := registry.Integer(windowsFIPSKey, "Enabled")
	switch {
	case !found:
		return FIPSOff // not set: off
	case enabled != 0:
		return FIPSOn
	}
	return FIPSOff
}
