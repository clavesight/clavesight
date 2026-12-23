package packages

// Windows has no package manager. Installed programs list themselves in
// the registry instead, under
// HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall (and the same
// key for 32-bit programs), which is what "Apps and features" shows. The
// reading is in windows_windows.go; this file picks out the programs that
// bring cryptography of their own rather than using Windows'.

import (
	"strings"
	"unicode"
)

// ManagerWindows is the Manager of a Windows installed program.
const ManagerWindows = "windows"

// cryptoProgramWords are words in program names that mean the program
// brings its own cryptography: OpenSSL and its relatives, SSH, VPN and
// encryption tools, Java, and programs that carry their own TLS (Python,
// Node.js and Git carry OpenSSL; Chromium browsers BoringSSL; Firefox NSS).
var cryptoProgramWords = map[string]bool{
	"openssl": true, "libressl": true, "wolfssl": true,
	"gnupg": true, "gpg4win": true, "openssh": true, "putty": true, "winscp": true, "filezilla": true, "mobaxterm": true,
	"openvpn": true, "wireguard": true, "strongswan": true, "stunnel": true,
	"java": true, "jdk": true, "jre": true, "openjdk": true, "temurin": true, "corretto": true, "zulu": true,
	"python": true, "node.js": true, "git": true, "curl": true,
	"chrome": true, "edge": true, "firefox": true, "thunderbird": true,
}

// IsCryptoProgram says whether a Windows program's name has one of the
// words: "Win64 OpenSSL v3.5.1", "Eclipse Temurin JRE with Hotspot 21",
// "Microsoft Edge". Whole words only, so "Digital" is not "git".
func IsCryptoProgram(name string) bool {
	words := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '.'
	})
	for _, word := range words {
		if cryptoProgramWords[strings.Trim(word, ".")] || cryptoProgramWords[word] {
			return true
		}
	}
	return false
}
