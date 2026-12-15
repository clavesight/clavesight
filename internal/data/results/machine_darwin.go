package results

import (
	"os/exec"
	"regexp"
)

// platformUUID finds the line "IOPlatformUUID" = "…" in ioreg's output.
var platformUUID = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([^"]+)"`)

// systemMachineID returns the Mac's hardware UUID (shown in System
// Information as "Hardware UUID"), read with the built-in ioreg tool. It
// returns "" if it cannot be read.
func systemMachineID() string {
	output, err := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return ""
	}
	if match := platformUUID.FindSubmatch(output); match != nil {
		return string(match[1])
	}
	return ""
}
