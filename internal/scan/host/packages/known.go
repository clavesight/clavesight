package packages

import "strings"

// cryptoPackages are packages worth listing in a host report even when no
// library file of theirs was found in the library folders: programs and
// settings that decide how the machine uses cryptography. The Red Hat
// family's names come first, then Debian's and Ubuntu's.
var cryptoPackages = map[string]bool{
	// OpenSSL and its parts.
	"openssl": true, "openssl-libs": true, "openssl-fips-provider": true, "openssl-fips-provider-so": true,
	"compat-openssl10": true, "compat-openssl11": true,
	// Other TLS and crypto libraries.
	"gnutls": true, "nss": true, "nss-softokn": true, "nss-softokn-freebl": true, "nss-util": true,
	"libgcrypt": true, "nettle": true, "libssh": true, "krb5-libs": true,
	// Post-quantum add-ons.
	"liboqs": true, "oqsprovider": true,
	// System-wide settings.
	"crypto-policies": true, "crypto-policies-scripts": true,
	// SSH and VPN software.
	"openssh": true, "openssh-server": true, "openssh-clients": true,
	"libreswan": true, "strongswan": true, "openvpn": true, "wireguard-tools": true, "tailscale": true, "netbird": true,
	// Java's Bouncy Castle, when packaged by the distribution.
	"bouncycastle": true,

	// Debian and Ubuntu. Library packages are named after the library
	// and its version (libssl3, libssl1.1), so old versions kept for
	// older programs show up as packages of their own. Debian 13 and
	// Ubuntu 24.04 renamed many to end in "t64" (libssl3t64), for 64-bit
	// time; IsCrypto ignores that ending.
	"libssl3": true, "libssl1.1": true, "libssl1.0.2": true, "libssl1.0.0": true, "libssl4": true, "openssl-provider-legacy": true,
	"libgnutls30": true, "gnutls-bin": true, "libnss3": true, "libgcrypt20": true,
	"libnettle8": true, "libnettle9": true, "libnettle6": true, "libhogweed6": true, "libhogweed7": true,
	"libssh-4": true, "libssh-gcrypt-4": true, "libkrb5-3": true,
	"openssh-client": true, "libbcprov-java": true,

	// Alpine. OpenSSL's libraries are packaged on their own (libcrypto3,
	// libssl3), and so is OpenSSH's client. LibreSSL's packages are named
	// after its version ("libressl3.8-libcrypto"), so IsCrypto matches
	// them by their start.
	"libcrypto3": true, "libcrypto1.1": true, "aws-lc": true, "openssh-client-default": true, "openssh-client-common": true,
	"openssh-keygen": true,

	// FreeBSD ports (the base system's own OpenSSL and OpenSSH are not
	// packages). Other OpenSSL versions are "openssl35" and so on.
	"openssl-quictls": true, "openssh-portable": true, "krb5": true, "openssl-oqsprovider": true,

	// Arch Linux, whose other names are those above. "openssl" is OpenSSL 4 there.
	"openssl-3": true, "openssl-1.1": true,
}

// IsCrypto says whether a package is one of the cryptography packages a
// host report lists.
func IsCrypto(name string) bool {
	return cryptoPackages[name] || cryptoPackages[strings.TrimSuffix(name, "t64")] ||
		strings.HasPrefix(name, "bouncycastle-") || strings.HasPrefix(name, "libressl") ||
		isVersionedOpenSSL(name)
}

// isVersionedOpenSSL says whether a name is "openssl" followed by digits,
// as FreeBSD's ports name OpenSSL versions other than the default
// ("openssl35", "openssl33").
func isVersionedOpenSSL(name string) bool {
	digits, found := strings.CutPrefix(name, "openssl")
	if !found || digits == "" {
		return false
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
