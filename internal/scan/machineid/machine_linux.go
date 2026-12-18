package machineid

import (
	"os"
	"strings"
)

// systemMachineID returns Linux's machine ID, made when the system was
// installed (systemd keeps it in /etc/machine-id; older systems have only
// the D-Bus copy). It returns "" if neither can be read.
func systemMachineID() string {
	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		data, err := os.ReadFile(path)
		if id := strings.TrimSpace(string(data)); err == nil && id != "" {
			return id
		}
	}
	return ""
}
