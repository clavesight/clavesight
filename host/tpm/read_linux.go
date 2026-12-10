//go:build linux

package tpm

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Read describes the first TPM, or returns nil if the machine has none.
// root is "/" except in tests.
func Read(root string) *Info {
	folder := filepath.Join(root, "sys/class/tpm/tpm0")
	if _, err := os.Stat(folder); err != nil {
		return nil
	}
	major, _ := os.ReadFile(filepath.Join(folder, "tpm_version_major"))
	switch strings.TrimSpace(string(major)) {
	case "2":
		info := &Info{Version: "2.0"}
		if err := ask(filepath.Join(root, "dev/tpmrm0"), command20, parse20, info); err != nil {
			info.Note = "its maker and firmware could not be read (run as root): " + err.Error()
		}
		return info
	case "1":
		info := &Info{Version: "1.2"}
		parseCaps(folder, info)
		return info
	}
	return &Info{Version: "unknown", Note: "the kernel does not say which version it is"}
}

var capsLine = regexp.MustCompile(`(?m)^(Manufacturer|Firmware version):\s*(\S+)`)

// parseCaps reads the "caps" file the kernel gives for a TPM 1.2:
//
//	Manufacturer: 0x49424d00
//	TCG version: 1.2
//	Firmware version: 18.158
func parseCaps(folder string, info *Info) {
	caps, err := os.ReadFile(filepath.Join(folder, "device/caps"))
	if err != nil {
		caps, err = os.ReadFile(filepath.Join(folder, "caps"))
	}
	if err != nil {
		info.Note = "its maker and firmware could not be read"
		return
	}
	for _, found := range capsLine.FindAllStringSubmatch(string(caps), -1) {
		if found[1] == "Firmware version" {
			info.Firmware = found[2]
		} else if number, err := strconv.ParseUint(found[2], 0, 32); err == nil {
			info.Manufacturer = text([]byte{byte(number >> 24), byte(number >> 16), byte(number >> 8), byte(number)})
		}
	}
}
