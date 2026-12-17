package certificates

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

// rootRegistry reads one registry root (the machine's, or the users'),
// always its 64-bit view, so the 32-bit build of clavesight sees the same
// stores as the 64-bit one. prefix is put before each key: "" for the
// machine, a user's SID for HKEY_USERS.
type rootRegistry struct {
	root   registry.Key
	prefix string
}

func (r rootRegistry) open(key string) (registry.Key, bool) {
	if r.prefix != "" {
		key = r.prefix + `\` + key
	}
	k, err := registry.OpenKey(r.root, key, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
	return k, err == nil
}

func (r rootRegistry) SubKeys(key string) []string {
	k, ok := r.open(key)
	if !ok {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	return names
}

func (r rootRegistry) Binary(key, name string) ([]byte, bool) {
	k, ok := r.open(key)
	if !ok {
		return nil, false
	}
	defer k.Close()
	value, _, err := k.GetBinaryValue(name)
	return value, err == nil
}

func (r rootRegistry) Number(key, name string) (uint32, bool) {
	k, ok := r.open(key)
	if !ok {
		return 0, false
	}
	defer k.Close()
	value, _, err := k.GetIntegerValue(name)
	return uint32(value), err == nil
}

func (r rootRegistry) Text(key, name string) (string, bool) {
	k, ok := r.open(key)
	if !ok {
		return "", false
	}
	defer k.Close()
	value, _, err := k.GetStringValue(name)
	return value, err == nil
}

// ReadSystem reads this machine's own certificates, and those of every
// user whose profile is loaded (logged on, or with a program running).
func ReadSystem() *Result {
	machine := rootRegistry{root: registry.LOCAL_MACHINE}
	result := Read(machine, "HKLM", "machine")
	result.AttachWindowsServices(ReadWindowsServices(machine))
	users, err := registry.OpenKey(registry.USERS, ``, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return result
	}
	names, _ := users.ReadSubKeyNames(-1)
	users.Close()
	for _, name := range names {
		// A person's profile is named S-1-5-21-...; "_Classes" is another
		// part of the same profile, and the short names are Windows' own.
		if !strings.HasPrefix(name, "S-1-5-21-") || strings.HasSuffix(name, "_Classes") {
			continue
		}
		more := Read(rootRegistry{root: registry.USERS, prefix: name}, `HKU\`+name, "user "+name)
		result.Certificates = append(result.Certificates, more.Certificates...)
		result.Pool = append(result.Pool, more.Pool...)
		result.Problems = append(result.Problems, more.Problems...)
	}
	return result
}

// ReadOtherSystemStores reads the machine's other certificate stores (see
// ReadOtherStores).
func ReadOtherSystemStores() ([]StoreCertificate, []string) {
	return ReadOtherStores(rootRegistry{root: registry.LOCAL_MACHINE})
}
