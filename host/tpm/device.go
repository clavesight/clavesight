//go:build linux || freebsd

package tpm

import (
	"os"
	"syscall"
)

// ask sends one command to the kernel's TPM device and reads the reply.
// (On Linux /dev/tpmrm0 shares the chip between programs.)
//
// The device is opened with syscall.Open, not os.OpenFile. For a device
// that can be polled, os.OpenFile switches to non-blocking mode, and Linux's
// TPM driver then works on the command in the background: the read could
// come before the answer and get nothing, which Go reports as EOF (about one
// scan in three on a test machine, 2026-12-13). Left blocking, the read
// waits for the answer.
func ask(device string, command []byte, parse func([]byte, *Info) error, info *Info) error {
	fd, err := syscall.Open(device, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: device, Err: err}
	}
	chip := os.NewFile(uintptr(fd), device) // stays blocking: os.NewFile keeps the mode it is given
	defer chip.Close()
	if _, err := chip.Write(command); err != nil {
		return err
	}
	reply := make([]byte, 4096)
	n, err := chip.Read(reply)
	if err != nil {
		return err
	}
	return parse(reply[:n], info)
}
