package signingkeys

import (
	"os"
	"path/filepath"
	"strconv"
)

// Linux shows the firmware's variables as files in
// /sys/firmware/efi/efivars, named NAME-GUID, each starting with four
// bytes of attributes before the value. Most can be read without root.
// shim's MokListRT can be too large for one variable and is then split
// (MokListRT, MokListRT1...); newer kernels also give it whole, without
// the attributes, in /sys/firmware/efi/mok-variables.

// The GUIDs the variables are filed under.
const (
	efiGlobal   = "8be4df61-93ca-11d2-aa0d-00e098032b8c" // SecureBoot, SetupMode, PK, KEK
	efiSecurity = "d719b2cb-3d3a-4596-a3bc-dad00e67656f" // db, dbx
	efiShim     = "605dab50-e046-4300-abb6-3dd810dd8b23" // MokListRT, MokListXRT
)

// ReadSecureBoot reads Secure Boot's state and keys. root is "/" (or a
// folder of test files).
func ReadSecureBoot(root string) *SecureBoot {
	if !exists(filepath.Join(root, "sys/firmware/efi")) {
		return &SecureBoot{NotUEFI: true}
	}
	folder := filepath.Join(root, "sys/firmware/efi/efivars")
	read := func(name, guid string) ([]byte, bool) {
		data, err := os.ReadFile(filepath.Join(folder, name+"-"+guid))
		if err != nil || len(data) < 4 {
			return nil, false
		}
		return data[4:], true // the attributes are passed over
	}

	result := &SecureBoot{Variables: map[string][]byte{}}
	if value, ok := read("SecureBoot", efiGlobal); ok && len(value) == 1 {
		result.State = "off"
		if value[0] == 1 {
			result.State = "on"
		}
	}
	if value, ok := read("SetupMode", efiGlobal); ok && len(value) == 1 && value[0] == 1 {
		result.State = "setup mode"
	}
	if result.State == "" && !exists(folder) {
		result.Problem = "the firmware's variables are not available (efivarfs is not mounted)"
		return result
	}
	for name, guid := range map[string]string{"PK": efiGlobal, "KEK": efiGlobal, "db": efiSecurity, "dbx": efiSecurity} {
		if value, ok := read(name, guid); ok {
			result.Variables[name] = value
		}
	}
	for _, name := range []string{"MokListRT", "MokListXRT"} {
		if whole, err := os.ReadFile(filepath.Join(root, "sys/firmware/efi/mok-variables", name)); err == nil {
			result.Variables[name] = whole
			continue
		}
		value, ok := read(name, efiShim)
		for part := 1; ok; part++ { // MokListRT1, MokListRT2...
			result.Variables[name] = append(result.Variables[name], value...)
			value, ok = read(name+strconv.Itoa(part), efiShim)
		}
	}
	return result
}
