package sysconfig

// This file reads this machine's registry for the readers of Windows'
// settings (SChannel, .NET, WinHTTP, the FIPS switch).

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

// systemRegistry reads HKEY_LOCAL_MACHINE, always its 64-bit view, so the
// 32-bit build of clavesight sees the same settings as the 64-bit one.
type systemRegistry struct{}

func (systemRegistry) open(key string) (registry.Key, bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, key,
		registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
	return k, err == nil
}

func (r systemRegistry) Integer(key, name string) (uint64, bool) {
	k, ok := r.open(key)
	if !ok {
		return 0, false
	}
	defer k.Close()
	value, _, err := k.GetIntegerValue(name)
	return value, err == nil
}

func (r systemRegistry) Strings(key, name string) ([]string, bool) {
	k, ok := r.open(key)
	if !ok {
		return nil, false
	}
	defer k.Close()
	if values, _, err := k.GetStringsValue(name); err == nil {
		return values, true
	}
	if value, _, err := k.GetStringValue(name); err == nil {
		return strings.Split(value, ","), true // group policy's cipher suite order
	}
	return nil, false
}

func (r systemRegistry) SubKeys(key string) []string {
	k, ok := r.open(key)
	if !ok {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	return names
}

// SystemRegistry is this machine's registry, for readers outside this
// package (SChannel's).
func SystemRegistry() Registry { return systemRegistry{} }

// ReadSystemWinHTTP reads this machine's WinHTTP protocol settings.
func ReadSystemWinHTTP(is64 bool) []WinHTTPSetting {
	return ReadWinHTTP(systemRegistry{}, is64)
}

// ReadSystemWindowsFIPS reads this machine's FIPS mode switch.
func ReadSystemWindowsFIPS() string {
	return WindowsFIPS(systemRegistry{})
}

// ReadSystemDotNet reads this machine's .NET Framework settings.
func ReadSystemDotNet(is64 bool) *DotNet {
	return ReadDotNet(systemRegistry{}, is64)
}
