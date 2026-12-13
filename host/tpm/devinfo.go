package tpm

// This file reads the output of FreeBSD's "devinfo -v", the list of the
// machine's devices. It is used only on FreeBSD (read_freebsd.go), but has
// no build tag, so its test runs anywhere.

import "strings"

// tpmIDs are the firmware (ACPI) names of a TPM: PNP0C31 for the usual
// interface (TPM 1.2, and many 2.0 chips) and MSFT0101 for a TPM 2.0.
var tpmIDs = []string{"PNP0C31", "MSFT0101"}

// devinfoListsTPM says whether devinfo's output lists a TPM, such as:
//
//	unknown pnpinfo _HID=PNP0C31 _UID=1 _CID=none at handle=\_SB_.PCI0.S08_.TPM_
//
// ("unknown" means no driver has taken the device.)
func devinfoListsTPM(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		for _, id := range tpmIDs {
			if strings.Contains(line, "_HID="+id) || strings.Contains(line, "_CID="+id) {
				return true
			}
		}
	}
	return false
}
