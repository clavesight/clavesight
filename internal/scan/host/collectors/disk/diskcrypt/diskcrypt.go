// Package diskcrypt finds encrypted volumes, LUKS (Linux), BitLocker
// (Windows, bitlocker.go), GELI (FreeBSD, geli.go) and that of ZFS (zfs.go), with each one's cipher and the ways it can be
// unlocked. LUKS is read from the volume's header.
//
// What matters for post-quantum readiness is the unlock methods. The data
// is encrypted with a symmetric cipher (AES), and a passphrase, a recovery
// key, a FIDO2 token or a TPM 2.0 keep the key without public-key
// cryptography. (A TPM 2.0 wraps a sealed key with a symmetric key from a
// seed that never leaves the chip; a TPM 1.2 uses RSA.) A Tang server (Clevis) or a smart card
// (PKCS #11) does use public-key cryptography, so someone with a copy of
// the disk could break it with a quantum computer. Any one unlock method
// is enough to open a volume, so one such method exposes it.
//
// A LUKS header is not encrypted, and for LUKS nothing is run. No salt,
// digest, key, password or address is recorded.
package diskcrypt

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Volume is one encrypted volume.
type Volume struct {
	Device   string // for example /dev/sda3
	MappedAs string // the name it is open under, if it is: "root"
	Format   string // "LUKS1", "LUKS2", "BitLocker", "GELI" or "ZFS"
	// Unprotected: encrypted, but protection is switched off, so the key
	// is stored on the disk (BitLocker "suspended").
	Unprotected bool
	Cipher      string // as the header writes it: "aes-xts-plain64"
	KeyBits     int    // of the volume key; XTS uses two halves, and GELI gives the size of one
	HeaderFile  string // where its LUKS header is, if not on the volume
	Check       string // how GELI checks the data for changes ("HMAC/SHA256"), "" if it does not
	Unlock      []Method
	SameKey     []string // other ZFS datasets with this key and cipher

	// Unread says why the header could not be read (Cipher and Unlock are
	// then empty): normally that the scan was not run as root.
	Unread string
}

// Method is one way to unlock a volume.
type Method struct {
	Type   string // one of the Method... words
	Detail string // for example "PBKDF2" or "Tang server, P-521"

	PublicKey bool // uses public-key cryptography
	Unknown   bool // whether it does cannot be told
	// Primitive is the public-key algorithm, where known: a curve such as
	// "P-521", or "RSA-2048".
	Primitive string
}

// The kinds of unlock method.
const (
	MethodPassphrase = "passphrase or key file"
	MethodRecovery   = "recovery key"
	MethodFIDO2      = "FIDO2 token"
	MethodTPM        = "TPM"
	MethodTang       = "network unlock (Clevis and Tang)"
	MethodSmartCard  = "smart card (PKCS #11)"
	MethodRandom     = "random key, new each time"
	MethodOther      = "other"
)

// Result is what was found.
type Result struct {
	Volumes []Volume

	// Unreadable counts disks that could not be opened (not root), which
	// may hold encrypted volumes that are not open.
	Unreadable int
}

// Read looks at every disk and partition. root is "/" except in tests.
func Read(root string) (Result, error) {
	result := Result{}
	partitions, err := os.ReadFile(filepath.Join(root, "proc/partitions"))
	if err != nil {
		return result, err
	}
	open := openVolumes(root)
	elsewhere := headersElsewhere(root)

	for _, line := range strings.Split(string(partitions), "\n") {
		// "major minor blocks name"; the first line is the heading.
		fields := strings.Fields(line)
		if len(fields) != 4 || fields[0] == "major" || strings.HasPrefix(fields[3], "ram") {
			continue
		}
		device := "/dev/" + fields[3]
		mapped, isOpen := open[fields[3]]
		volume, found, err := readHeader(filepath.Join(root, device))
		if !found && !errors.Is(err, fs.ErrPermission) {
			if header := elsewhere.of(fields[3], mapped.name); header != "" {
				if volume, found, err = readHeader(filepath.Join(root, header)); found {
					volume.HeaderFile = header
				}
			}
		}
		switch {
		case errors.Is(err, fs.ErrPermission):
			// The kernel still says which volumes are open.
			if !isOpen {
				result.Unreadable++
				continue
			}
			volume = Volume{Format: mapped.format, Unread: "the disk cannot be read without root"}
		case found && err != nil:
			volume.Unread = err.Error()
		case !found && isOpen:
			// cryptsetup can keep the header in a file or on another disk
			// (--header), and the kernel does not say where. It is not in crypttab.
			volume = Volume{Format: mapped.format, Unread: "its header is not on this disk (it is kept elsewhere, or damaged)"}
		case !found:
			continue // not encrypted, or no medium in the drive
		}
		volume.Device, volume.MappedAs = device, mapped.name
		result.Volumes = append(result.Volumes, volume)
	}
	sort.Slice(result.Volumes, func(i, j int) bool { return result.Volumes[i].Device < result.Volumes[j].Device })
	return result, nil
}

type openVolume struct{ name, format string }

// openVolumes maps each underlying partition name to the LUKS volume open
// on it. The kernel lists them in /sys/block/dm-N: dm/uuid begins
// "CRYPT-LUKS2-", and slaves/ names the partitions underneath.
func openVolumes(root string) map[string]openVolume {
	open := map[string]openVolume{}
	folders, _ := filepath.Glob(filepath.Join(root, "sys/block/dm-*"))
	for _, folder := range folders {
		uuid, err := os.ReadFile(filepath.Join(folder, "dm/uuid"))
		kind := strings.Split(string(uuid), "-")
		if err != nil || len(kind) < 3 || kind[0] != "CRYPT" || !strings.HasPrefix(kind[1], "LUKS") {
			continue
		}
		name, _ := os.ReadFile(filepath.Join(folder, "dm/name"))
		under, _ := os.ReadDir(filepath.Join(folder, "slaves"))
		for _, partition := range under {
			open[partition.Name()] = openVolume{strings.TrimSpace(string(name)), kind[1]}
		}
	}
	return open
}
