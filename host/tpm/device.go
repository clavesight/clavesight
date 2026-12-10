//go:build linux || freebsd

package tpm

import "os"

// ask sends one command to the kernel's TPM device and reads the reply.
// (On Linux /dev/tpmrm0 shares the chip between programs.)
func ask(device string, command []byte, parse func([]byte, *Info) error, info *Info) error {
	chip, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		return err
	}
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
