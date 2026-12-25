package openssh

import (
	"golang.org/x/sys/windows/registry"

	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
)

// sshdServiceProgram is the program the "sshd" service runs, which is the
// SSH server in use when more than one is installed (Windows' own, and a
// newer one from the Win32-OpenSSH project). "" if there is no service.
func sshdServiceProgram() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\sshd`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()
	command, kind, err := key.GetStringValue("ImagePath")
	if err != nil {
		return ""
	}
	if kind == registry.EXPAND_SZ {
		if expanded, err := registry.ExpandString(command); err == nil {
			command = expanded
		}
	}
	return programOf(command)
}

// sshdStarts says whether the server is set to start (see opensshreport.Server): its
// service starts with the machine (2), only by hand (3) or never (4). Windows
// installs it as 3. Without a service nothing starts it.
func sshdStarts(_, _ string) string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\sshd`, registry.QUERY_VALUE)
	if err == registry.ErrNotExist {
		return opensshreport.StartsNo
	}
	if err != nil {
		return ""
	}
	defer key.Close()
	start, _, err := key.GetIntegerValue("Start")
	switch {
	case err != nil:
		return ""
	case start <= 2:
		return opensshreport.StartsYes
	}
	return opensshreport.StartsNo
}
