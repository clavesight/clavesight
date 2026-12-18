package machineid

import (
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// systemMachineID returns FreeBSD's machine ID: the kernel's host UUID
// (kern.hostuuid), taken from the machine's firmware or made when the
// system was installed, and kept in /etc/hostid. It returns "" if neither
// can be read, or the UUID is all zeros (firmware that gives none).
func systemMachineID() string {
	id, err := unix.Sysctl("kern.hostuuid")
	if err != nil || !usableUUID(id) {
		data, _ := os.ReadFile("/etc/hostid")
		id = string(data)
	}
	id = strings.TrimSpace(id)
	if !usableUUID(id) {
		return ""
	}
	return id
}

// usableUUID rejects an empty or all-zero UUID.
func usableUUID(id string) bool {
	return strings.Trim(strings.TrimSpace(id), "0-") != ""
}
