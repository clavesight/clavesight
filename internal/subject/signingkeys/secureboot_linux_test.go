package signingkeys

import (
	"os"
	"path/filepath"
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

func TestSecureBootStates(t *testing.T) {
	const attributes = "\x07\x00\x00\x00"
	for what, test := range map[string]struct {
		secure, setup string // the variables' contents, "" for not there
		want          string
	}{
		"on":                {attributes + "\x01", attributes + "\x00", "on"},
		"off":               {attributes + "\x00", attributes + "\x00", "off"},
		"on, one variable":  {attributes + "\x01", "", "on"},
		"setup mode":        {attributes + "\x00", attributes + "\x01", "setup mode"},
		"only setup mode":   {"", attributes + "\x01", "setup mode"},
		"not there":         {"", "", ""},
		"cut short":         {"\x07\x00", attributes, ""},
		"longer than it is": {attributes + "\x01\x01", attributes + "\x01\x01", ""},
	} {
		root := t.TempDir()
		folder := "sys/firmware/efi/efivars/"
		os.MkdirAll(filepath.Join(root, folder), 0o755)
		if test.secure != "" {
			write(t, root, folder+"SecureBoot-"+efiGlobal, test.secure)
		}
		if test.setup != "" {
			write(t, root, folder+"SetupMode-"+efiGlobal, test.setup)
		}
		if got := ReadSecureBoot(root); got.State != test.want || got.Problem != "" || got.NotUEFI {
			t.Errorf("%s: %+v", what, got)
		}
	}
	// The variables may not be offered at all, as in some containers.
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "sys/firmware/efi"), 0o755)
	if got := ReadSecureBoot(root); got.NotUEFI || got.State != "" || got.Problem == "" {
		t.Errorf("no efivars: %+v", got)
	}
	// Each variable is kept under its own name.
	root = t.TempDir()
	for name, guid := range map[string]string{"PK": efiGlobal, "KEK": efiGlobal, "db": efiSecurity, "dbx": efiSecurity, "MokListXRT": efiShim} {
		write(t, root, "sys/firmware/efi/efivars/"+name+"-"+guid, attributes+name)
	}
	got := ReadSecureBoot(root)
	for _, name := range []string{"PK", "KEK", "db", "dbx", "MokListXRT"} {
		if string(got.Variables[name]) != name {
			t.Errorf("%s: %q", name, got.Variables[name])
		}
	}
}
