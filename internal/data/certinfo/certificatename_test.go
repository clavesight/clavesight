package certinfo

import "testing"

func TestCertificateName(t *testing.T) {
	const fingerprint = "0123456789abcdef0123"
	for _, c := range []struct {
		subject     string
		dnsNames    []string
		fingerprint string
		name, short string
	}{
		{"CN=web,O=Example", []string{"web.example"}, fingerprint, "CN=web,O=Example", "web"},
		{"", []string{"web.example", "other.example"}, fingerprint, "web.example", "web.example"},
		{" ", nil, fingerprint, "SHA-256 0123456789abcdef...", "SHA-256 0123456789abcdef..."},
		{"", nil, "", "(no name)", "(no name)"},
	} {
		if got := CertificateName(c.subject, c.dnsNames, c.fingerprint); got != c.name {
			t.Errorf("CertificateName(%q) = %q, want %q", c.subject, got, c.name)
		}
		if got := ShortCertificateName(c.subject, c.dnsNames, c.fingerprint); got != c.short {
			t.Errorf("ShortCertificateName(%q) = %q, want %q", c.subject, got, c.short)
		}
	}
}
