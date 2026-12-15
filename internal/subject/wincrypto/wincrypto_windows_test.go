package wincrypto

import "testing"

// These tests run only on Windows, against the machine's own files and
// CNG: every supported Windows has bcrypt.dll and RSA.

func TestSystemFiles(t *testing.T) {
	files, problems := SystemFiles()
	if len(problems) > 0 {
		t.Errorf("problems: %v", problems)
	}
	found := false
	for _, f := range files {
		t.Logf("%-22s %-18s %s (%s)", f.Name, f.Version, f.Description, f.Path)
		if f.Name == "bcrypt.dll" && f.Version != "" {
			found = true
		}
	}
	if !found {
		t.Error("bcrypt.dll not found, or without a version")
	}
}

func TestAlgorithms(t *testing.T) {
	algorithms, err := Algorithms()
	if err != nil {
		t.Fatal(err)
	}
	hasRSA := false
	for _, a := range algorithms {
		t.Logf("%-20s %s", a.Name, a.Kind)
		hasRSA = hasRSA || a.Name == "RSA"
	}
	if !hasRSA {
		t.Error("RSA not listed")
	}
	t.Logf("capabilities: %v", Capabilities(algorithms))
}
