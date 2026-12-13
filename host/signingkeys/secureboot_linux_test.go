package signingkeys

import (
	"testing"
	"time"
)

func TestReadSecureBootLinux(t *testing.T) {
	if got := ReadSecureBoot(t.TempDir()); !got.NotUEFI {
		t.Errorf("no /sys/firmware/efi should be a BIOS machine: %+v", got)
	}

	root := t.TempDir()
	attributes := "\x07\x00\x00\x00" // efivarfs puts four bytes of attributes first
	certificate := string(testCertificate(t, "Test UEFI CA", time.Now().AddDate(1, 0, 0)))
	db := string(signatureList(x509GUID, microsoftGUID, []byte(certificate)))
	efivars := "sys/firmware/efi/efivars/"
	write(t, root, efivars+"SecureBoot-"+efiGlobal, attributes+"\x01")
	write(t, root, efivars+"SetupMode-"+efiGlobal, attributes+"\x00")
	write(t, root, efivars+"db-"+efiSecurity, attributes+db)
	// MokListRT split in two variables, as shim does when it is large.
	write(t, root, efivars+"MokListRT-"+efiShim, attributes+db[:50])
	write(t, root, efivars+"MokListRT1-"+efiShim, attributes+db[50:])

	got := ReadSecureBoot(root)
	if got.State != "on" || got.NotUEFI || string(got.Variables["db"]) != db || string(got.Variables["MokListRT"]) != db {
		t.Errorf("got %+v", got)
	}
	if _, set := got.Variables["PK"]; set {
		t.Error("PK is not set")
	}

	// Newer kernels give MokListRT whole in mok-variables.
	write(t, root, "sys/firmware/efi/mok-variables/MokListRT", "whole")
	if got := ReadSecureBoot(root); string(got.Variables["MokListRT"]) != "whole" {
		t.Errorf("MokListRT: %q", got.Variables["MokListRT"])
	}
}
