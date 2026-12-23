package certreport

import "testing"

func TestWords(t *testing.T) {
	if got := (MachineCertificate{KeyLocation: "in the TPM"}).KeyLocationText(); got != "private key: in the TPM" {
		t.Errorf("without a provider: %q", got)
	}
	if got := (MachineCertificate{KeyLocation: "in the TPM", KeyProvider: "Microsoft"}).KeyLocationText(); got != "private key: in the TPM, Microsoft" {
		t.Errorf("with one: %q", got)
	}
	if got := CertificateFileItem(CertificateFile{Path: "/a.crt", Subject: "CN=a"}); got != "Certificate file /a.crt (a)" {
		t.Errorf("a file: %q", got)
	}
	if got := CertificateFileItem(CertificateFile{Path: "HKCU", Store: "My", Subject: "CN=a"}); got != "Certificate in Windows store My (a)" {
		t.Errorf("a store: %q", got)
	}
}
