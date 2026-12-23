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

// A TPM 2.0 is asked through its device. A file stands in for it here: the
// command is written over its first bytes, and what follows is the answer.
func TestReadAsksTheChip(t *testing.T) {
	for name, test := range map[string]struct{ device, want string }{
		"answers":      {string(make([]byte, len(command20))) + string(reply20(8)), "TPM 2.0, IFX SLB9670, firmware 7.85.17.51968"},
		"refuses":      {string(make([]byte, len(command20))) + "\x80\x01\x00\x00\x00\x0a\x00\x00\x01\x01", "its maker and firmware could not be read: the TPM's answer could not be read"},
		"says nothing": {"", "its maker and firmware could not be read: EOF"},
	} {
		root := t.TempDir()
		for path, contents := range map[string]string{"sys/class/tpm/tpm0/tpm_version_major": "2\n", "dev/tpmrm0": test.device} {
			os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0o755)
			os.WriteFile(filepath.Join(root, path), []byte(contents), 0o600)
		}
		info := Read(root)
		if got := info.Note; got != test.want && info.String() != test.want {
			t.Errorf("%s: %+v, want %q", name, info, test.want)
		}
	}
}

// Older kernels keep "caps" beside the version, and it may hold no number.
func TestCapsElsewhere(t *testing.T) {
	folder := t.TempDir()
	os.WriteFile(filepath.Join(folder, "caps"), []byte("Manufacturer: 0x49465800\nFirmware version: 4.40\n"), 0o600)
	info := &Info{}
	parseCaps(folder, info)
	if info.Manufacturer != "IFX" || info.Firmware != "4.40" || info.Note != "" {
		t.Errorf("%+v", info)
	}
	os.WriteFile(filepath.Join(folder, "caps"), []byte("Manufacturer: 0xABCDEF0123\n"), 0o600)
	info = &Info{}
	parseCaps(folder, info)
	if info.Manufacturer != "" {
		t.Errorf("not a maker: %+v", info)
	}
}
