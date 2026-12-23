package diskcrypt

// This file reads a LUKS header. Both versions start with "LUKS\xba\xbe"
// and a two-byte version number.
//
// LUKS1 is a fixed binary layout. LUKS2 has a 4096-byte binary part, then
// JSON text describing the key slots, the data's cipher and "tokens",
// which say what unlocks a key slot other than a typed passphrase.

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
)

var magic = []byte{'L', 'U', 'K', 'S', 0xba, 0xbe}

// maxHeader is the largest LUKS2 header there can be.
const maxHeader = 4 * 1024 * 1024

// readHeader reads a device or image file. found is false if it is not a
// LUKS volume.
func readHeader(path string) (volume Volume, found bool, err error) {
	file, err := os.Open(path)
	if err != nil {
		return volume, false, err
	}
	defer file.Close()

	start := make([]byte, 4096)
	if _, err := io.ReadFull(file, start); err != nil {
		return volume, false, err
	}
	if !bytes.HasPrefix(start, magic) {
		return volume, false, nil
	}
	switch binary.BigEndian.Uint16(start[6:8]) {
	case 1:
		volume = readLUKS1(start)
		// Clevis keeps its settings for LUKS1 in a "luksmeta" area between
		// the header and the data (whose start, in 512-byte sectors, is at
		// byte 104).
		if size := 512 * int64(binary.BigEndian.Uint32(start[104:108])); size > 4096 && size <= maxHeader {
			area := make([]byte, size-4096)
			n, _ := io.ReadFull(file, area)
			if bytes.Contains(area[:n], []byte("LUKSMETA")) {
				volume.add(Method{Type: MethodOther, Unknown: true,
					Detail: "has a luksmeta area, which LUKS1 uses for network unlock (not read)"})
			}
		}
		return volume, true, nil
	case 2:
		size := binary.BigEndian.Uint64(start[8:16])
		if size <= 4096 || size > maxHeader {
			return Volume{Format: "LUKS2"}, true, errors.New("the header's size is not believable")
		}
		text := make([]byte, size-4096)
		if _, err := io.ReadFull(file, text); err != nil {
			return Volume{Format: "LUKS2"}, true, err
		}
		volume, err = readLUKS2(bytes.TrimRight(text, "\x00"))
		return volume, true, err
	}
	return volume, false, nil
}

// text reads a fixed-size, zero-filled text field.
func text(field []byte) string {
	before, _, _ := bytes.Cut(field, []byte{0})
	return string(before)
}

// readLUKS1 reads the older format: cipher name at byte 8, mode at 40,
// hash at 72, key length at 108, and eight 48-byte key slots from 208,
// each starting 00 AC 71 F3 when in use.
func readLUKS1(header []byte) Volume {
	volume := Volume{
		Format:  "LUKS1",
		Cipher:  text(header[8:40]) + "-" + text(header[40:72]),
		KeyBits: 8 * int(binary.BigEndian.Uint32(header[108:112])),
	}
	inUse := 0
	for slot := 0; slot < 8; slot++ {
		if binary.BigEndian.Uint32(header[208+48*slot:]) == 0x00AC71F3 {
			inUse++
		}
	}
	if inUse > 0 {
		volume.Unlock = append(volume.Unlock, Method{Type: MethodPassphrase,
			Detail: "PBKDF2 with " + text(header[72:104])})
	}
	// LUKS1 has no tokens, so a second key slot may be something other
	// than a passphrase.
	if inUse > 1 {
		volume.Unlock = append(volume.Unlock, Method{Type: MethodOther, Unknown: true,
			Detail: "LUKS1 does not say what its other key slots are for (it could be network unlock)"})
	}
	return volume
}

// luks2 is the part of the JSON that is needed.
type luks2 struct {
	Keyslots map[string]struct {
		Type    string `json:"type"`
		KeySize int    `json:"key_size"`
		KDF     struct {
			Type string `json:"type"`
		} `json:"kdf"`
	} `json:"keyslots"`
	Tokens   map[string]json.RawMessage `json:"tokens"`
	Segments map[string]struct {
		Encryption string `json:"encryption"`
	} `json:"segments"`
}

// token is the part of a token that is needed.
type token struct {
	Type     string   `json:"type"`
	Keyslots []string `json:"keyslots"`
	JWE      struct {
		Protected string `json:"protected"`
	} `json:"jwe"` // Clevis
}

func readLUKS2(contents []byte) (Volume, error) {
	volume := Volume{Format: "LUKS2"}
	header := luks2{}
	if err := json.Unmarshal(contents, &header); err != nil {
		return volume, errors.New("the header's description could not be read: " + err.Error())
	}
	for _, number := range sorted(header.Segments) {
		volume.Cipher = header.Segments[number].Encryption
	}

	// The tokens, and which key slots they open.
	claimed := map[string]bool{}
	for _, number := range sorted(header.Tokens) {
		t := token{}
		if json.Unmarshal(header.Tokens[number], &t) != nil {
			t.Type = "unreadable"
		}
		if len(t.Keyslots) == 0 {
			continue // opens nothing
		}
		for _, slot := range t.Keyslots {
			claimed[slot] = true
		}
		volume.add(tokenMethods(t)...)
	}
	// Key slots no token claims are opened by typing a passphrase (or a
	// key file).
	for _, number := range sorted(header.Keyslots) {
		slot := header.Keyslots[number]
		if slot.Type != "luks2" {
			continue
		}
		volume.KeyBits = 8 * slot.KeySize
		if !claimed[number] {
			volume.add(Method{Type: MethodPassphrase, Detail: slot.KDF.Type})
		}
	}
	return volume, nil
}

// add adds methods not already listed.
func (v *Volume) add(methods ...Method) {
	for _, method := range methods {
		if !slices.Contains(v.Unlock, method) {
			v.Unlock = append(v.Unlock, method)
		}
	}
}

func sorted[V any](m map[string]V) []string {
	keys := []string{}
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// tokenMethods says what a token unlocks with.
func tokenMethods(t token) []Method {
	switch t.Type {
	case "systemd-tpm2":
		return []Method{{Type: MethodTPM}}
	case "systemd-fido2":
		return []Method{{Type: MethodFIDO2}}
	case "systemd-recovery":
		return []Method{{Type: MethodRecovery}}
	case "systemd-pkcs11":
		return []Method{{Type: MethodSmartCard, Detail: "an RSA or elliptic curve key", PublicKey: true}}
	case "clevis":
		return clevisMethods(t.JWE.Protected, 0)
	}
	return []Method{{Type: MethodOther, Detail: "token of type " + t.Type, Unknown: true}}
}

// shareNote marks a method that is one of several to be used together.
const shareNote = `(one share of a combined "sss" unlock)`

// clevisMethods reads Clevis's description, the first part of a "JWE": base64
// text holding JSON that names the "pin" used. The pin "sss" combines
// several others, each described by its own JWE.
func clevisMethods(protected string, depth int) []Method {
	description := struct {
		EPK struct {
			Curve string `json:"crv"`
		} `json:"epk"`
		Clevis struct {
			Pin string `json:"pin"`
			SSS struct {
				Threshold int      `json:"t"` // how many shares are needed
				JWE       []string `json:"jwe"`
			} `json:"sss"`
		} `json:"clevis"`
	}{}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(protected, "="))
	if err == nil {
		err = json.Unmarshal(decoded, &description)
	}
	unknown := []Method{{Type: MethodOther, Detail: "Clevis, settings not understood", Unknown: true}}
	if err != nil || depth > 3 {
		return unknown
	}
	switch description.Clevis.Pin {
	case "tang":
		curve := description.EPK.Curve
		return []Method{{Type: MethodTang, Detail: strings.TrimSpace("elliptic curve " + curve), PublicKey: true, Primitive: curve}}
	case "tpm2":
		return []Method{{Type: MethodTPM, Detail: "through Clevis"}}
	case "sss":
		methods := []Method{}
		breakable := 0 // the shares that can be got by breaking public keys
		for _, part := range description.Clevis.SSS.JWE {
			first, _, _ := strings.Cut(part, ".")
			share := clevisMethods(first, depth+1)
			// A share that is a combination itself has several methods, but
			// is still one share.
			if slices.ContainsFunc(share, func(m Method) bool { return m.PublicKey }) {
				breakable++
			}
			for _, method := range share {
				if !strings.Contains(method.Detail, shareNote) { // once is enough, however deep
					method.Detail = strings.TrimSpace(method.Detail + " " + shareNote)
				}
				methods = append(methods, method)
			}
		}
		// If more shares are needed than can be got by breaking public
		// keys, breaking them does not open the volume.
		if t := description.Clevis.SSS.Threshold; breakable < t {
			for i := range methods {
				if methods[i].PublicKey {
					methods[i].PublicKey = false
					methods[i].Detail += fmt.Sprintf(": %d shares are needed, so breaking public keys is not enough", t)
				}
			}
		}
		if len(methods) > 0 {
			return methods
		}
	}
	return unknown
}
