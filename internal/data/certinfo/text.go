package certinfo

import "strings"

// Text names the key as the reports do: "RSA 2048 bits", "ECDSA P-256",
// "Ed25519".
func (key PublicKeyReport) Text() string {
	return KeyText(key.Algorithm, int(key.Bits), key.Curve)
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
