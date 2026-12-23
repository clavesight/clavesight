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
//
// The parts of a name are separated by commas, or by "+" for two at the same
// level. A comma or "+" inside a value has a backslash before it, as some other
// characters do ("CN=Example\\, Inc. Root,O=Example"), which is taken away again.
func ShortName(name string) string {
	var part strings.Builder // the part being read, without its backslashes
	escaped := false
	for _, char := range name {
		switch {
		case escaped:
			part.WriteRune(char)
			escaped = false
		case char == '\\':
			escaped = true
		case char == ',' || char == '+':
			if common, found := strings.CutPrefix(part.String(), "CN="); found {
				return common
			}
			part.Reset()
		default:
			part.WriteRune(char)
		}
	}
	if escaped { // a backslash at the very end escapes nothing
		part.WriteRune('\\')
	}
	if common, found := strings.CutPrefix(part.String(), "CN="); found {
		return common
	}
	return name
}
