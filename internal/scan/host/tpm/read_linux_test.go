package tpm

import (
	"os"
	"path/filepath"
	"testing"
)

// TestReadFromTheKernelsFiles: what is read without asking the TPM itself.
func TestReadFromTheKernelsFiles(t *testing.T) {
	machine := func(files map[string]string) string {
		root := t.TempDir()
		for name, content := range files {
			path := filepath.Join(root, "sys/class/tpm/tpm0", name)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	if got := Read(t.TempDir()); got != nil {
		t.Errorf("no TPM: %+v", got)
	}
	got := Read(machine(map[string]string{"tpm_version_major": "1\n",
		"device/caps": "Manufacturer: 0x49424d00\nTCG version: 1.2\nFirmware version: 18.158\n"}))
	if got == nil || got.Version != "1.2" || got.Manufacturer != "IBM" || got.Firmware != "18.158" {
		t.Errorf("TPM 1.2: %+v", got)
	}
	got = Read(machine(map[string]string{"tpm_version_major": "1\n"}))
	if got == nil || got.Note == "" {
		t.Errorf("TPM 1.2 that says nothing: %+v", got)
	}
	got = Read(machine(map[string]string{"tpm_version_major": "2\n"}))
	if got == nil || got.Version != "2.0" || got.Note == "" { // no device to ask
		t.Errorf("TPM 2.0 that cannot be asked: %+v", got)
	}
	got = Read(machine(map[string]string{"other": ""}))
	if got == nil || got.Version != "unknown" {
		t.Errorf("a TPM of unsaid version: %+v", got)
	}
}
