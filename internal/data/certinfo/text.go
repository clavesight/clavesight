package certinfo

import "strings"

// Text names the key as the reports do: "RSA 2048 bits", "ECDSA P-256",
// "Ed25519".
func (key PublicKeyReport) Text() string {
	return KeyText(key.Algorithm, int(key.Bits), key.Curve)
}

// CertificateName names a certificate by its subject, or, when that is empty
// (many certificates now have none), by its first host name, or else by the
// start of its fingerprint.
func CertificateName(subject string, dnsNames []string, fingerprint string) string {
	switch {
	case strings.TrimSpace(subject) != "":
		return FriendlyNames(subject)
	case len(dnsNames) > 0:
		return dnsNames[0]
	case len(fingerprint) > 16:
		return "SHA-256 " + fingerprint[:16] + "..."
	}
	return "(no name)"
}

// ShortCertificateName is CertificateName with only the common name, if the
// subject has one.
func ShortCertificateName(subject string, dnsNames []string, fingerprint string) string {
	return ShortName(CertificateName(subject, dnsNames, fingerprint))
}

// ShortName is a distinguished name's common name if it has one, or the
// whole name.
func ShortName(name string) string {
	for _, part := range strings.Split(name, ",") {
		if strings.HasPrefix(part, "CN=") {
			return strings.TrimPrefix(part, "CN=")
		}
	}
	return name
}
