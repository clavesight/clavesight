package vncreport

import "fmt"

// The table of VNC security types: the numbers a server sends, what each is
// called and its building blocks. The scanner (scan/protocols/vnc) reads the numbers
// from the server and uses DescribeType and DescribeSubtype to report them;
// the policy uses AllAlgorithmNames to check a policy file's names.

// Security type numbers (IANA "RFB security types").
const (
	TypeNone        byte = 1
	TypePassword    byte = 2
	TypeRSAAES      byte = 5
	TypeRSAAESne    byte = 6
	TypeTight       byte = 16
	TypeTLS         byte = 18
	TypeVeNCrypt    byte = 19
	TypeApple       byte = 30
	TypeRSAAES256   byte = 129
	TypeRSAAES256ne byte = 130
)

// The building blocks. "VNC-no-encryption" means the session (screen and
// keyboard) travels unprotected; "VNC-no-password" that anyone may connect.
const (
	noEncryption = "VNC-no-encryption"
	noPassword   = "VNC-no-password"
)

type typeInfo struct {
	name       string
	primitives []string
}

var securityTypes = map[byte]typeInfo{
	TypeNone:        {"None", []string{noPassword, noEncryption}},
	TypePassword:    {"VNC password", []string{noEncryption}},
	TypeRSAAES:      {"RSA-AES", []string{"RSA-key-transport", "AES-128", "SHA-1"}},
	TypeRSAAESne:    {"RSA-AES, login only", []string{"RSA-key-transport", "SHA-1", noEncryption}},
	TypeTight:       {"Tight", []string{noEncryption}},
	TypeTLS:         {"TLS (anonymous)", []string{"anonymous"}},
	TypeVeNCrypt:    {"VeNCrypt", nil},
	TypeApple:       {"Apple Diffie-Hellman", []string{noEncryption}},
	TypeRSAAES256:   {"RSA-AES-256", []string{"RSA-key-transport", "AES-256", "SHA-256"}},
	TypeRSAAES256ne: {"RSA-AES-256, login only", []string{"RSA-key-transport", "SHA-256", noEncryption}},

	// UltraVNC's own numbers (from its rfbproto.h). Its logins protect at
	// most the password, not the session. Types with no building blocks are
	// not classified: the "SecureVNC" plugin does encrypt, but how is not
	// visible here, and 116 and 117 are only markers saying what the server
	// supports, not ways of logging in.
	17:  {"UltraVNC", []string{noEncryption}},
	112: {"UltraVNC MS-Logon", []string{noEncryption}},
	113: {"UltraVNC MS-Logon II", []string{noEncryption}},
	114: {"UltraVNC SecureVNC plugin", nil},
	115: {"UltraVNC SecureVNC plugin", nil},
	116: {"UltraVNC marker, not a login method", nil},
	117: {"UltraVNC marker, not a login method", nil},
	118: {"UltraVNC MS-Logon III", []string{noEncryption}},
	119: {"UltraVNC MS-Logon IV", []string{noEncryption}},
}

// VeNCrypt subtypes. Those with a certificate are judged by the TLS scan, so
// they have no building blocks of their own.
var veNCryptTypes = map[uint32]typeInfo{
	256: {"VeNCrypt Plain", []string{noEncryption}},
	257: {"VeNCrypt TLSNone", []string{"anonymous", noPassword}},
	258: {"VeNCrypt TLSVnc", []string{"anonymous"}},
	259: {"VeNCrypt TLSPlain", []string{"anonymous"}},
	260: {"VeNCrypt X509None", []string{noPassword}},
	261: {"VeNCrypt X509Vnc", nil},
	262: {"VeNCrypt X509Plain", nil},
}

// The VeNCrypt subtypes with a certificate, and those with anonymous TLS,
// each strongest first.
var (
	CertificateSubtypes = []uint32{262, 261, 260}
	AnonymousSubtypes   = []uint32{259, 258, 257}
)

// DescribeType reports a security type by its number.
func DescribeType(number byte) TypeReport {
	info, known := securityTypes[number]
	if !known {
		info.name = fmt.Sprintf("unknown type %d", number)
	}
	return TypeReport{ID: int(number), Name: info.name, Primitives: info.primitives}
}

// DescribeSubtype reports a VeNCrypt subtype by its number.
func DescribeSubtype(number uint32) TypeReport {
	info, known := veNCryptTypes[number]
	if !known {
		info.name = fmt.Sprintf("unknown VeNCrypt subtype %d", number)
	}
	return TypeReport{ID: int(number), Name: info.name, Primitives: info.primitives, Subtype: true}
}

// AllPrimitives lists every building block this scanner can report, apart
// from key sizes. The tests use it to check the built-in policy covers them.
func AllPrimitives() []string {
	return []string{noEncryption, noPassword, "RSA-key-transport", "anonymous", "AES-128", "AES-256", "SHA-1", "SHA-256"}
}

// AllAlgorithmNames lists the names of the security types the tables above
// know. A policy file's "algorithms" rules are matched against them, so the
// policy package uses the list to catch a misspelt one.
func AllAlgorithmNames() []string {
	names := []string{}
	for _, info := range securityTypes {
		names = append(names, info.name)
	}
	for _, info := range veNCryptTypes {
		names = append(names, info.name)
	}
	return names
}
