package sysconfig

// This file holds what the readers of Windows' settings share: the registry
// they read (the real one in registry_windows.go, a made-up one in the tests)
// and Windows' FIPS mode switch.

// Registry is the part of the Windows registry this file reads, under
// HKEY_LOCAL_MACHINE. Keys are written as in regedit, with backslashes.
type Registry interface {
	// Integer reads a DWORD or QWORD value.
	Integer(key, name string) (value uint64, found bool)
	// Strings reads a REG_MULTI_SZ value, or a REG_SZ value as a
	// comma-separated list (as group policy writes the cipher suite
	// order).
	Strings(key, name string) (values []string, found bool)
	// SubKeys lists the keys directly under a key.
	SubKeys(key string) []string
}

// WindowsFIPSKey is the registry key that holds Windows' FIPS mode switch.
const WindowsFIPSKey = `SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy`

// WindowsFIPS reads Windows' FIPS mode switch ("System cryptography: Use
// FIPS compliant algorithms"): FIPSOn or FIPSOff (not set means off).
func WindowsFIPS(registry Registry) string {
	enabled, found := registry.Integer(WindowsFIPSKey, "Enabled")
	switch {
	case !found:
		return FIPSOff // not set: off
	case enabled != 0:
		return FIPSOn
	}
	return FIPSOff
}
