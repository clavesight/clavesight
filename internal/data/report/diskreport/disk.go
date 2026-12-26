// Package diskreport is the part of a machine's report about how its disks
// are protected: the encrypted volumes, and the security chip (TPM) that can
// unlock them.
package diskreport

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/scalar"
)

// Volume is one encrypted volume.
type Volume struct {
	Device   string `json:"device"`
	MappedAs string `json:"mapped_as,omitempty"`
	Format   string `json:"format"`
	// Unprotected: the key is stored on the disk (protection off).
	Unprotected bool        `json:"unprotected"`
	Cipher      string      `json:"cipher,omitempty"`
	KeyBits     scalar.Bits `json:"key_bits"`

	// Algorithm names the data cipher by its real strength, for example
	// "AES-256-XTS" (XTS uses two keys, so its key is twice as long).
	Algorithm  string         `json:"algorithm,omitempty"`
	Primitives []string       `json:"primitives"`
	Unlock     []UnlockMethod `json:"unlock"`
	Unread     string         `json:"unread,omitempty"`

	// HeaderFile is where the volume's LUKS header is, if not on the volume.
	HeaderFile string `json:"header_file,omitempty"`

	// SameKey are other datasets of ZFS with the same key and cipher, by name.
	SameKey []string `json:"same_key,omitempty"`
}

// UnlockMethod is one way to open a volume.
type UnlockMethod struct {
	Type      string     `json:"type"`
	Detail    string     `json:"detail,omitempty"`
	PublicKey scalar.Tri `json:"public_key"`

	Primitives []string `json:"primitives"`
}

// Encryption is what was found of encrypted volumes.
type Encryption struct {
	Volumes []Volume `json:"volumes"`
	// NotChecked says why volumes could not be listed at all.
	NotChecked string `json:"not_checked,omitempty"`
	// DisksNotReadable counts disks that could not be looked at.
	DisksNotReadable int `json:"disks_not_readable"`
}

// TPM describes the machine's security chip. Anything the chip would not
// say is empty. The TPM reader fills it in (its tpm.Info is this type).
type TPM struct {
	Version      string `json:"version"` // "1.2" or "2.0"
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"` // the maker's "vendor string"
	Firmware     string `json:"firmware,omitempty"`
	// Note says why details are missing.
	Note string `json:"note,omitempty"`
}

// String is the TPM on one line, for example
// "TPM 2.0, IFX SLB9670, firmware 7.85.17.51968".
func (i TPM) String() string {
	text := "TPM " + i.Version
	if name := strings.TrimSpace(i.Manufacturer + " " + i.Model); name != "" {
		text += ", " + name
	}
	if i.Firmware != "" {
		text += ", firmware " + i.Firmware
	}
	return text
}

// The names the policy's verdicts use for these (judgement.Item.Part), and in
// each comment what the item is.
const (
	PartDiskVolume = "disk_volume" // Volume.Device
	PartDiskUnlock = "disk_unlock" // UnlockItem
)

// UnlockItem is an encrypted volume's unlock method, as judged.
func UnlockItem(device, method string) string { return device + ": " + method }
