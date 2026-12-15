//go:build freebsd

package tpm

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"time"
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
		// No device: either there is no TPM, or FreeBSD's tpm driver is
		// not loaded (it is not by default), which only the firmware's
		// list of devices shows.
		if (root == "/" || root == "") && tpmWithoutDriver() {
			return &Info{Version: "unknown", Note: "a TPM is attached, but FreeBSD's tpm driver is not loaded, so it could not be asked; load it with kldload tpm"}
		}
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
	return &Info{Version: "unknown", Note: notAskedNote("it could not be asked", err)}
}

// tpmWithoutDriver asks FreeBSD's own devinfo program (always at
// /usr/sbin/devinfo; no root needed) whether the firmware lists a TPM. It
// only lists devices. Any failure counts as no.
func tpmWithoutDriver() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "/usr/sbin/devinfo", "-v").Output()
	return err == nil && devinfoListsTPM(string(output))
}
