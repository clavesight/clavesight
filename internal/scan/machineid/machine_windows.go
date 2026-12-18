package machineid

import "golang.org/x/sys/windows/registry"

// systemMachineID returns Windows's machine GUID, made when Windows was
// installed (or when a cloned image was generalised with sysprep). It
// returns "" if it cannot be read.
func systemMachineID() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`,
		registry.QUERY_VALUE|registry.WOW64_64KEY) // the 64-bit view, which holds the value
	if err != nil {
		return ""
	}
	defer key.Close()
	id, _, err := key.GetStringValue("MachineGuid")
	if err != nil {
		return ""
	}
	return id
}
