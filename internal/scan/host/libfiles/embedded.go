package libfiles

// This file finds OpenSSL built into another program's file, which no
// library file name gives away: Node.js (the official builds, and the
// copies shipped inside other software) and Python's "cryptography"
// package (as installed by pip). Used by the disk search.
//
// Only files with the names below are read. Whether OpenSSL is really
// inside is decided by its build text `OPENSSLDIR: "..."`, which belongs
// to the library itself. A program that merely uses the system's OpenSSL
// can still mention a version ("OpenSSL 3.5.5", from the headers it was
// built with), as Debian's python3-cryptography does, but has no such
// text. Checked with the official Node 18 and 26 images, Debian's node and
// python3-cryptography, and cryptography 51 from pip (December 2026).
//
// rustls and Chromium's BoringSSL are found by builtin.go. Not found:
// anything else that builds OpenSSL in under another name.

import (
	"path/filepath"
	"regexp"
	"strings"
)

// What OpenSSL was found inside; shown as the library's description.
const (
	InsideNode         = "built into Node.js"
	InsideCryptography = "built into Python's cryptography package"
)

// embeddedVersionText is OpenSSL's own version line, with its date
// ("OpenSSL 3.5.9 29 Sep 2026"), so that other mentions of a version
// (error messages, documentation) are not taken for it.
var embeddedVersionText = regexp.MustCompile(`OpenSSL (\d+\.\d+\.\d+[a-z]?)(?:-fips)? +(?:FIPS +)?\d{1,2} [A-Z][a-z]{2} \d{4}`)

// MayEmbed says whether a file's name makes it worth reading for a
// built-in OpenSSL, and what it would be built into.
func MayEmbed(path string) (inside string, ok bool) {
	name := filepath.Base(path)
	switch {
	case name == "node" || name == "node.exe" || strings.HasPrefix(name, "libnode.so"):
		return InsideNode, true
	case (strings.HasPrefix(name, "_rust") || strings.HasPrefix(name, "_openssl")) &&
		(strings.HasSuffix(name, ".so") || strings.HasSuffix(name, ".pyd")) &&
		strings.Contains(filepath.ToSlash(path), "/cryptography/"):
		return InsideCryptography, true
	}
	return "", false
}

// IdentifyEmbedded reads a file that MayEmbed picked. found is false if
// it holds no OpenSSL of its own.
func IdentifyEmbedded(path, inside string) (result Found, found bool, err error) {
	contents, err := readBinary(path)
	if err != nil || contents == nil || !openSSLDirText.Match(contents) {
		return Found{}, false, err
	}
	match := embeddedVersionText.FindSubmatch(contents)
	if match == nil {
		return Found{}, false, nil
	}
	result = Found{Name: "OpenSSL", Version: string(match[1]), Path: path, Description: inside}
	result.Capabilities, result.Primitives = details(result.Name, result.Version, contents)
	return result, true, nil
}
