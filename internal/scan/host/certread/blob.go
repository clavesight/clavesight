package certread

import (
	"encoding/binary"
	"strings"
	"unicode/utf16"
)

// The Blob property IDs (wincrypt.h) used outside this file.
const (
	PropKeyProviderInfo = 2  // CERT_KEY_PROV_INFO_PROP_ID: where the private key is
	PropFriendlyName    = 11 // CERT_FRIENDLY_NAME_PROP_ID
	PropCertificate     = 32 // the certificate (DER)
)

// BlobProperties splits a certificate's Blob value in a Windows store into
// its properties, by property ID.
func BlobProperties(blob []byte) map[int][]byte {
	properties := map[int][]byte{}
	for len(blob) >= 12 {
		id := binary.LittleEndian.Uint32(blob[0:4])
		length := binary.LittleEndian.Uint32(blob[8:12])
		if uint64(length) > uint64(len(blob)-12) {
			break // damaged: keep what was read
		}
		properties[int(id)] = blob[12 : 12+length]
		blob = blob[12+length:]
	}
	return properties
}

// FriendlyName reads the friendly name from a Blob's properties, or "".
func FriendlyName(properties map[int][]byte) string {
	name := properties[PropFriendlyName]
	if len(name) < 2 {
		return ""
	}
	units := make([]uint16, len(name)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(name[2*i:])
	}
	return strings.TrimRight(string(utf16.Decode(units)), "\x00")
}
