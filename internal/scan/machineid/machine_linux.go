package machineid

import (
	"os"
	"regexp"
	"strings"
)

// systemMachineID returns Linux's machine ID, made when the system was
// installed (systemd keeps it in /etc/machine-id; older systems have only
// the D-Bus copy). It returns "" if neither holds one.
func systemMachineID() string {
	return firstMachineID("/etc/machine-id", "/var/lib/dbus/machine-id")
}

// machineIDFormat is what the file holds: 32 hexadecimal digits.
var machineIDFormat = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// firstMachineID gives the machine ID in the first of the files that has one.
// Anything else in a file is passed over: the image of a system that has not
// started yet says "uninitialized", and every machine where that was never
// replaced would have the same identity.
func firstMachineID(paths ...string) string {
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if id := strings.TrimSpace(string(data)); err == nil && machineIDFormat.MatchString(id) {
			return id
		}
	}
	return ""
}
