package machineid

import (
	"os"
	"path/filepath"
	"testing"
)

// TestFirstMachineID: only a real machine ID counts, from the first file that
// has one. The word in the image of a system not yet started is the same on
// every machine made from it.
func TestFirstMachineID(t *testing.T) {
	const id, other = "0123456789abcdef0123456789abcdef", "FEDCBA9876543210FEDCBA9876543210"
	folder := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	second := write("second", other+"\n")
	for text, want := range map[string]string{
		id + "\n": id, "uninitialized\n": other, "": other, "\n": other, id[:31]: other, id + "0": other, id + "\n" + id: other,
	} {
		if got := firstMachineID(write("first", text), second); got != want {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
	if got := firstMachineID(filepath.Join(folder, "missing"), second); got != other {
		t.Errorf("the first file missing: %q", got)
	}
	if got := firstMachineID(filepath.Join(folder, "missing"), write("first", "uninitialized")); got != "" {
		t.Errorf("no ID anywhere: %q", got)
	}
}
