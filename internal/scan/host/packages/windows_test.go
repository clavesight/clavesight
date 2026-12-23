package packages

import "testing"

func TestIsCryptoProgram(t *testing.T) {
	yes := []string{"Win64 OpenSSL v3.5.1", "Eclipse Temurin JRE with Hotspot 21.0.5+11 (x64)", "Microsoft Edge",
		"Git", "Node.js", "Python 3.13.1 (64-bit)", "PuTTY release 0.83 (64-bit)", "FileZilla 3.70.0", "MobaXterm", "Tool (Python.)", "Java(TM) SE Development Kit 17"}
	no := []string{"Digital Camera Tool", "QEMU guest agent", "Microsoft Visual C++ 2022 X64 Minimum Runtime", "Edgecase Viewer"}
	for _, name := range yes {
		if !IsCryptoProgram(name) {
			t.Errorf("%q: want yes", name)
		}
	}
	for _, name := range no {
		if IsCryptoProgram(name) {
			t.Errorf("%q: want no", name)
		}
	}
	if purl := (Package{Manager: ManagerWindows, Name: "Git", Version: "2.47"}).PURL(); purl != "" {
		t.Errorf("Windows program purl = %q, want none", purl)
	}
}
