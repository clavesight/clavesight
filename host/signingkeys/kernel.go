package signingkeys

// The Linux kernel checks the signatures of the modules (drivers) it
// loads, and with IMA of files, against keys in its own keyrings:
//
//   - .builtin_trusted_keys: built into the kernel when it was compiled
//     (the distribution's kernel signing key, and others it chose);
//   - .secondary_trusted_keys: keys added later, signed by a built-in one;
//   - .machine: the Machine Owner Keys shim passes on (Secure Boot);
//   - .platform: the firmware's db keys, for starting another kernel
//     (kexec);
//   - .ima: keys for file signatures (Integrity Measurement Architecture);
//   - .blacklist: what is refused (hashes and keys), counted only.
//
// The keyrings are read through /proc/keys, which describes each key, and
// the keyctl system call, which lists a keyring's members
// (kernel_linux.go). Both need root. The kernel gives each key's name,
// key identifier and kind ("X509.rsa"), but not its size: asking for it
// (KEYCTL_PKEY_QUERY) is refused even to root, and no distribution tried
// ships the certificates as files (Red Hat's kernel-keys folder has its
// Secure Boot CA, not the kernel's key). The modules' own signatures would
// give the signing key's size, but they are inside xz-compressed files,
// which Go's standard library cannot read.

import (
	"bufio"
	"strconv"
	"strings"
)

// KernelKeys is what was read of the kernel's module signing.
type KernelKeys struct {
	Release string // the running kernel ("6.12.0-264.24.1.el10_3.x86_64")

	// From the kernel's build settings (CONFIG_MODULE_SIG,
	// CONFIG_MODULE_SIG_FORCE, CONFIG_MODULE_SIG_HASH); Settings is false
	// when they were not found.
	Settings      bool
	ModuleSigning bool
	Forced        bool
	Hash          string // "sha512"
	// SigEnforce is module.sig_enforce (set at start-up); Lockdown is
	// "none", "integrity" or "confidentiality" ("" if not known). Lockdown
	// (which Secure Boot usually turns on) also refuses unsigned modules.
	SigEnforce bool
	Lockdown   string

	Keys    []KernelKey
	Refused int // entries in .blacklist
	// NotRead says why the keyrings were not read ("needs root").
	NotRead string
}

// KernelKey is one key in a kernel keyring.
type KernelKey struct {
	Keyring string // ".builtin_trusted_keys" ...
	Name    string // "AlmaLinux kernel signing key"
	KeyID   string // the subject key identifier, hexadecimal
	// Algorithm is "RSA", "ECDSA" (with Curve, which gives its size),
	// "ML-DSA-65" and so on. An RSA key's size is not known.
	Algorithm string
	Curve     string
}

// KernelKeyrings are the keyrings listed, in the order shown.
var KernelKeyrings = []string{".builtin_trusted_keys", ".secondary_trusted_keys", ".machine", ".platform", ".ima"}

// procKey is one line of /proc/keys.
type procKey struct {
	serial      uint32
	kind        string // "keyring", "asymmetri" (cut to nine letters) ...
	description string
}

// parseProcKeys reads /proc/keys. A line is:
//
//	07e491c8 I------  1 perm 1f030000  0  0 asymmetri AlmaLinux kernel signing key: 0ffb1d...9b: X509.rsa 80038e9b []
//
// serial, flags, usage, timeout, permissions, owner, group, type, then
// the description and its summary.
func parseProcKeys(text string) map[uint32]procKey {
	keys := map[uint32]procKey{}
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 9 {
			continue
		}
		serial, err := strconv.ParseUint(fields[0], 16, 32)
		if err != nil {
			continue
		}
		// The description is everything after the eighth field. (Joining
		// the fields again turns a double space into one, which does not
		// matter here.)
		description := strings.Join(fields[8:], " ")
		keys[uint32(serial)] = procKey{serial: uint32(serial), kind: fields[7], description: description}
	}
	return keys
}

// keyringSerials finds the serial numbers of the named keyrings
// (".builtin_trusted_keys: 8" is a keyring's description).
func keyringSerials(keys map[uint32]procKey) map[string]uint32 {
	serials := map[string]uint32{}
	for serial, key := range keys {
		if key.kind != "keyring" {
			continue
		}
		name, _, _ := strings.Cut(key.description, ":")
		serials[name] = serial
	}
	return serials
}

// kernelKeysFrom lists the keys of each keyring. members gives a
// keyring's members (the keyctl call).
func kernelKeysFrom(procKeys string, members func(serial uint32) []uint32) (keys []KernelKey, refused int, found bool) {
	all := parseProcKeys(procKeys)
	serials := keyringSerials(all)
	if _, ok := serials[".builtin_trusted_keys"]; !ok {
		return nil, 0, false
	}
	for _, keyring := range KernelKeyrings {
		serial, ok := serials[keyring]
		if !ok {
			continue
		}
		for _, member := range members(serial) {
			key, ok := all[member]
			if !ok || key.kind != "asymmetri" { // a keyring inside (.secondary holds .builtin)
				continue
			}
			keys = append(keys, describeKernelKey(keyring, key.description))
		}
	}
	if serial, ok := serials[".blacklist"]; ok {
		refused = len(members(serial))
	}
	return keys, refused, true
}

// describeKernelKey reads an asymmetric key's description:
// "NAME: KEYID: X509.ALGORITHM SHORTID [RESTRICTION]".
func describeKernelKey(keyring, description string) KernelKey {
	parts := strings.Split(description, ": ")
	k := KernelKey{Keyring: keyring, Name: description}
	if len(parts) < 3 {
		return k
	}
	summary := parts[len(parts)-1]
	k.KeyID = parts[len(parts)-2]
	k.Name = strings.Join(parts[:len(parts)-2], ": ")
	kind, _, _ := strings.Cut(summary, " ")
	_, algorithm, _ := strings.Cut(kind, ".") // "X509.rsa"
	k.Algorithm, k.Curve = kernelAlgorithm(algorithm)
	return k
}

// kernelAlgorithm turns the kernel's name for a key's algorithm into
// ours: "rsa", "ecdsa-nist-p256", "mldsa65" and so on.
func kernelAlgorithm(name string) (algorithm, curve string) {
	switch {
	case name == "rsa":
		return "RSA", ""
	case strings.HasPrefix(name, "ecdsa"):
		curves := map[string]string{"p192": "P-192", "p256": "P-256", "p384": "P-384", "p521": "P-521"}
		return "ECDSA", curves[name[strings.LastIndex(name, "-")+1:]]
	case strings.HasPrefix(strings.ReplaceAll(name, "-", ""), "mldsa"): // "mldsa65" or "ml-dsa-65"
		return "ML-DSA-" + strings.TrimPrefix(strings.ReplaceAll(name, "-", ""), "mldsa"), ""
	case name == "ecrdsa":
		return "EC-RDSA", "" // Russia's GOST signatures
	case name == "sm2":
		return "SM2", ""
	}
	return name, ""
}

// parseKernelConfig reads the module-signing lines of a kernel's build
// settings (/boot/config-RELEASE):
//
//	CONFIG_MODULE_SIG=y
//	CONFIG_MODULE_SIG_HASH="sha512"
func parseKernelConfig(text string, k *KernelKeys) {
	for _, line := range strings.Split(text, "\n") {
		name, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		switch name {
		case "CONFIG_MODULE_SIG":
			k.Settings, k.ModuleSigning = true, value == "y"
		case "CONFIG_MODULE_SIG_FORCE":
			k.Forced = value == "y"
		case "CONFIG_MODULE_SIG_HASH":
			k.Hash = strings.Trim(value, `"`)
		}
	}
	if !k.Settings && strings.Contains(text, "CONFIG_") {
		k.Settings = true // a config without CONFIG_MODULE_SIG: not checked
	}
}

// lockdownMode reads /sys/kernel/security/lockdown, where the mode in
// force is in brackets: "[none] integrity confidentiality".
func lockdownMode(text string) string {
	_, rest, found := strings.Cut(text, "[")
	if !found {
		return ""
	}
	mode, _, _ := strings.Cut(rest, "]")
	return mode
}
