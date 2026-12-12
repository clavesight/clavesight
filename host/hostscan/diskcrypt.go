package hostscan

// This file reports encrypted volumes (host/diskcrypt: LUKS on Linux,
// BitLocker on Windows) and answers "data at rest": is any volume unlocked by a method that
// uses public-key cryptography, which a quantum computer could break?
//
// It is answered separately from TLS and SSH, and does not affect them.

import (
	"errors"
	"runtime"
	"strings"

	"github.com/clavesight/clavesight/host/diskcrypt"
	"github.com/clavesight/clavesight/wording"
)

// EncryptedVolume is one encrypted volume.
type EncryptedVolume struct {
	Device   string `json:"device"`
	MappedAs string `json:"mapped_as,omitempty"`
	Format   string `json:"format"`
	// Unprotected: the key is stored on the disk (protection off).
	Unprotected bool   `json:"unprotected,omitempty"`
	Cipher      string `json:"cipher,omitempty"`
	KeyBits     int    `json:"key_bits,omitempty"`

	// Algorithm names the data cipher by its real strength, for example
	// "AES-256-XTS" (XTS uses two keys, so its key is twice as long).
	Algorithm      string         `json:"algorithm,omitempty"`
	Primitives     []string       `json:"primitives,omitempty"`
	Classification string         `json:"classification,omitempty"`
	Reason         string         `json:"reason,omitempty"`
	Unlock         []UnlockMethod `json:"unlock"`
	Unread         string         `json:"unread,omitempty"`
}

// UnlockMethod is one way to open a volume.
type UnlockMethod struct {
	Type      string `json:"type"`
	Detail    string `json:"detail,omitempty"`
	PublicKey string `json:"public_key"` // "yes", "no" or "unknown"

	Primitives     []string `json:"primitives,omitempty"`
	Classification string   `json:"classification,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

// collectDiskEncryption lists the encrypted volumes of a Linux or Windows
// machine.
func collectDiskEncryption(report *Report, root string) {
	var result diskcrypt.Result
	var err error
	if runtime.GOOS == "windows" {
		result, err = diskcrypt.ReadBitLocker()
	} else {
		result, err = diskcrypt.Read(root)
	}
	report.DiskEncryption = &DiskEncryption{Volumes: []EncryptedVolume{}, DisksNotReadable: result.Unreadable}
	if err != nil {
		report.DiskEncryption.NotChecked = err.Error()
		if !errors.Is(err, diskcrypt.ErrNeedsAdministrator) {
			report.Problems = append(report.Problems, "could not look for encrypted volumes: "+err.Error())
		}
		return
	}
	for _, found := range result.Volumes {
		volume := EncryptedVolume{Device: found.Device, MappedAs: found.MappedAs, Format: found.Format,
			Cipher: found.Cipher, KeyBits: found.KeyBits, Unprotected: found.Unprotected, Unread: found.Unread, Unlock: []UnlockMethod{}}
		volume.Algorithm, volume.Primitives = diskcrypt.CipherName(found.Cipher, found.KeyBits)
		for _, m := range found.Unlock {
			method := UnlockMethod{Type: m.Type, Detail: m.Detail, PublicKey: ReadyNo}
			switch {
			case m.Unknown:
				method.PublicKey = ReadyUnknown
			case m.PublicKey:
				method.PublicKey = ReadyYes
			}
			// Only names the policy knows; a volume's header is not trusted.
			switch m.Primitive {
			case "P-256", "P-384", "P-521", "RSA-2048":
				method.Primitives = []string{m.Primitive}
			}
			volume.Unlock = append(volume.Unlock, method)
		}
		report.DiskEncryption.Volumes = append(report.DiskEncryption.Volumes, volume)
	}
}

// diskParts are the "data at rest" parts of the readiness summary.
func diskParts(d *DiskEncryption) []PQPart {
	parts := []PQPart{}
	for _, v := range d.Volumes {
		part := PQPart{Protocol: "Disk", What: v.Format + " volume", Path: v.Device, PostQuantum: ReadyYes}
		if v.MappedAs != "" {
			part.What += " " + v.MappedAs
		}
		exposed, unknown := []string{}, []string{}
		for _, method := range v.Unlock {
			switch method.PublicKey {
			case ReadyYes:
				exposed = append(exposed, method.Type)
			case ReadyUnknown:
				unknown = append(unknown, method.Detail)
			}
		}
		switch {
		case v.Unprotected:
			part.PostQuantum, part.Why = ReadyNo, "protection is switched off, so the key is on the disk for anyone to read"
		case v.Unread != "":
			part.PostQuantum, part.Why = ReadyUnknown, v.Unread
		case len(exposed) > 0:
			part.PostQuantum, part.Why = ReadyNo, "can be unlocked using public-key cryptography: "+strings.Join(exposed, ", ")
		case len(unknown) > 0:
			part.PostQuantum, part.Why = ReadyUnknown, strings.Join(unknown, "; ")
		default:
			part.Why = "no unlock method uses public-key cryptography"
		}
		parts = append(parts, part)
	}
	if d.NotChecked != "" {
		parts = append(parts, PQPart{Protocol: "Disk", What: "encrypted volumes", PostQuantum: ReadyUnknown, Why: d.NotChecked})
	}
	if d.DisksNotReadable > 0 {
		parts = append(parts, PQPart{Protocol: "Disk", What: wording.Count(d.DisksNotReadable, "disk") + " not readable",
			PostQuantum: ReadyUnknown, Why: "run as root to look for encrypted volumes that are not open"})
	}
	return parts
}
