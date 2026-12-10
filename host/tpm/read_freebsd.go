//go:build freebsd

package tpm

import (
	"os"
	"path/filepath"
)

// Read describes the TPM, or returns nil if there is no TPM device (the
// "tpm" driver makes /dev/tpm0 for a 2.0 chip and /dev/tpm for a 1.2).
// The chip is asked as a 2.0 and then as a 1.2.
func Read(root string) *Info {
	device := ""
	for _, name := range []string{"dev/tpm0", "dev/tpm"} {
		if _, err := os.Stat(filepath.Join(root, name)); err == nil {
			device = filepath.Join(root, name)
			break
		}
	}
	if device == "" {
		return nil
	}
	info := &Info{Version: "2.0"}
	err := ask(device, command20, parse20, info)
	if err == nil {
		return info
	}
	old := &Info{Version: "1.2"}
	if ask(device, command12, parse12, old) == nil {
		return old
	}
	return &Info{Version: "unknown", Note: "it could not be asked (run as root): " + err.Error()}
}
