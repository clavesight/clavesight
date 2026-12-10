package truststore

// This file reads Windows' trust stores (windows.go) from this machine's
// registry.

import "golang.org/x/sys/windows/registry"

// systemRegistry reads HKEY_LOCAL_MACHINE, always its 64-bit view, so the
// 32-bit build of clavesight sees the same stores as the 64-bit one.
type systemRegistry struct{}

func (systemRegistry) open(key string) (registry.Key, bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, key,
		registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
	return k, err == nil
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

func (r systemRegistry) Binary(key, name string) ([]byte, bool) {
	k, ok := r.open(key)
	if !ok {
		return nil, false
	}
	defer k.Close()
	value, _, err := k.GetBinaryValue(name)
	return value, err == nil
}

// ReadSystemWindows reads this machine's Windows trust stores.
func ReadSystemWindows() *Result {
	return ReadWindows(systemRegistry{})
}
