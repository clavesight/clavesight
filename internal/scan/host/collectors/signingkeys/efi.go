package signingkeys

// Secure Boot keeps its keys in UEFI firmware variables, each a series
// of "signature lists" (UEFI specification, section 32.4.1,
// EFI_SIGNATURE_LIST):
//
//	SignatureType       16 bytes, a GUID: what the entries are (X.509
//	                    certificate, SHA-256 hash, bare RSA-2048 key...)
//	SignatureListSize    4 bytes, little-endian: the whole list's size
//	SignatureHeaderSize  4 bytes: a header after these fields (always 0 in practice)
//	SignatureSize        4 bytes: each entry's size
//	then the entries:    the owner's GUID (16 bytes), then the data
//
// The variables (secureboot_*.go reads them):
//
//   - PK, the platform key: the machine's owner (usually its maker),
//     which may change KEK;
//   - KEK, key exchange keys: may change db and dbx (Microsoft's, and
//     the maker's);
//   - db: the certificates (and hashes) boot software must be signed by
//     or match: Microsoft's Windows and third-party UEFI CAs, and so on;
//   - dbx: what is refused, mostly hashes of known-bad boot programs;
//   - MokListRT and MokListXRT (Linux, from shim): the Machine Owner Keys
//     shim adds to db and dbx, including the distribution's own.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Signature types (GUIDs), as written in text.
const (
	efiCertX509    = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072"
	efiCertSHA256  = "c1c41626-504c-4092-aca9-41f936934328"
	efiCertRSA2048 = "3c5766e8-269c-4e34-aa14-ed776e85b3b6"
)

// knownOwners names the owners (GUIDs) that are worth a name.
var knownOwners = map[string]string{
	"77fa9abd-0359-4d32-bd60-28f4e78f784b": "Microsoft",
	"605dab50-e046-4300-abb6-3dd810dd8b23": "shim",
	"6dc40ae4-2ee8-9c4c-a314-0fc7b2008710": "Canonical",
}

// SignatureEntry is one entry of a signature list.
type SignatureEntry struct {
	// Kind is "X.509", "SHA-256", "RSA-2048" (a bare RSA public key's
	// modulus) or "other" (older hash kinds, certificate hashes).
	Kind string
	// Owner is the owner's GUID, or its name where known.
	Owner string
	Data  []byte
}

// ParseSignatureLists reads a firmware variable's signature lists.
func ParseSignatureLists(data []byte) ([]SignatureEntry, error) {
	entries := []SignatureEntry{}
	for len(data) > 0 {
		if len(data) < 28 {
			return entries, errors.New("signature list cut short")
		}
		kind := guidText(data[0:16])
		// Compared as 64-bit numbers, as a damaged size could be negative as
		// an int on a 32-bit machine.
		list64 := int64(binary.LittleEndian.Uint32(data[16:20]))
		header64 := int64(binary.LittleEndian.Uint32(data[20:24]))
		entry64 := int64(binary.LittleEndian.Uint32(data[24:28]))
		if list64 < 28 || list64 > int64(len(data)) || entry64 <= 16 || 28+header64 > list64 ||
			(entry64 > list64 && 28+header64 < list64) { // a list may be empty, whatever its entries' size
			return entries, errors.New("signature list sizes do not fit")
		}
		listSize, headerSize, entrySize := int(list64), int(header64), int(entry64)
		list := data[28+headerSize : listSize]
		data = data[listSize:]
		for len(list) >= entrySize {
			entry := SignatureEntry{Kind: "other", Owner: guidText(list[0:16]), Data: list[16:entrySize]}
			if name, known := knownOwners[entry.Owner]; known {
				entry.Owner = name
			}
			switch kind {
			case efiCertX509:
				entry.Kind = "X.509"
			case efiCertSHA256:
				entry.Kind = "SHA-256"
			case efiCertRSA2048:
				entry.Kind = "RSA-2048"
			}
			entries = append(entries, entry)
			list = list[entrySize:]
		}
	}
	return entries, nil
}

// guidText writes a GUID the usual way: its first three parts are
// stored little-endian, the rest as they are.
func guidText(b []byte) string {
	return strings.ToLower(fmt.Sprintf("%08x-%04x-%04x-%x-%x",
		binary.LittleEndian.Uint32(b[0:4]), binary.LittleEndian.Uint16(b[4:6]),
		binary.LittleEndian.Uint16(b[6:8]), b[8:10], b[10:16]))
}

// SecureBoot is what was read of Secure Boot.
type SecureBoot struct {
	// State is "on", "off" or "setup mode" (no platform key yet: any
	// software can enrol keys), or "" when it could not be read.
	State string
	// NotUEFI is true when the machine started the older way (BIOS),
	// without Secure Boot.
	NotUEFI bool
	// Variables holds each variable's signature lists, by name: "PK",
	// "KEK", "db", "dbx", "MokListRT", "MokListXRT". A variable not set
	// is missing.
	Variables map[string][]byte
	// Problem says why something could not be read ("run as
	// administrator").
	Problem string
}

// VariableOrder is the order the variables are reported in.
var VariableOrder = []string{"PK", "KEK", "db", "MokListRT", "dbx", "MokListXRT"}
