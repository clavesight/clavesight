//go:build !linux && !windows

package signingkeys

import "syscall"

// ReadSecureBoot says how the machine started. Secure Boot's keys are
// read on Linux and Windows only: on FreeBSD they would need the efivar
// library's device (/dev/efi), not read yet. On FreeBSD the machine's
// start method is in the sysctl machdep.bootmethod ("BIOS" or "UEFI").
func ReadSecureBoot(root string) *SecureBoot {
	method, err := syscall.Sysctl("machdep.bootmethod")
	switch {
	case err != nil:
		return nil // macOS and others: not looked at
	case method == "BIOS":
		return &SecureBoot{NotUEFI: true}
	}
	return &SecureBoot{Problem: "the machine starts with UEFI, but Secure Boot's keys are not read on this system yet"}
}
