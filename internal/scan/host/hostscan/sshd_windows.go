package hostscan

import "golang.org/x/sys/windows/registry"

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
