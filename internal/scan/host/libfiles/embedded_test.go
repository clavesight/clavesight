package libfiles

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
)

func TestEmbedded(t *testing.T) {
	for path, want := range map[string]string{
		"/usr/local/bin/node":          softwarereport.InsideNode,
		`/opt/app/node.exe`:            softwarereport.InsideNode,
		"/usr/lib/x86_64/libnode.so.1": softwarereport.InsideNode,
		"/x/site-packages/cryptography/hazmat/bindings/_rust.abi3.so": softwarereport.InsideCryptography,
		"/x/site-packages/other/_rust.abi3.so":                        "",
		"/usr/bin/nodejs-helper":                                      "",
	} {
		if inside, _ := MayEmbed(path); inside != want {
			t.Errorf("%s: %q", path, inside)
		}
	}

	read := func(text string) (Found, bool) {
		path := filepath.Join(t.TempDir(), "node")
		if err := os.WriteFile(path, []byte("\x7fELF\x00"+text+"\x00"), 0o755); err != nil {
			t.Fatal(err)
		}
		f, found, err := IdentifyEmbedded(path, softwarereport.InsideNode)
		if err != nil {
			t.Fatal(err)
		}
		return f, found
	}
	f, found := read("see OpenSSL 1.1.0 docs\x00OpenSSL 3.0.16 11 Feb 2025\x00OPENSSLDIR: \"/etc/ssl\"")
	if !found || f.Version != "3.0.16" || f.Name != "OpenSSL" || f.Description != softwarereport.InsideNode {
		t.Errorf("built in: %v %+v", found, f)
	}
	// Linked to the system's OpenSSL: a version, but no OPENSSLDIR.
	if _, found := read("OpenSSL 3.5.5 27 Jan 2026"); found {
		t.Error("a program using the system's OpenSSL counted as having its own")
	}
}
