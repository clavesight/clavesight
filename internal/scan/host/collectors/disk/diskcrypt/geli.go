package diskcrypt

// GELI, FreeBSD's disk encryption. The kernel describes every disk, partition and encrypted
// volume in one XML text (the sysctl kern.geom.confxml), which any user can read. It gives
// the cipher of each open volume. A closed one is known by the metadata in its last
// sector, which only root can read:
//
//	0   "GEOM::ELI" and zeros       16  version (all numbers are little-endian)
//	20  flags                       24  cipher
//	26  key length                  28  check of the data (not in version 0)
//	30  size of the volume          42  number of rounds for the passphrase, -1 for none
//	    then the salt, the keys (encrypted), and an MD5 of all before it
//
// (sys/geom/eli/g_eli.h; tried 2026-12-26 with FreeBSD 15.1.) GELI knows two ways to open a
// volume, a passphrase and a key file, together or alone. Neither uses public-key
// cryptography. That a key file is needed besides a passphrase is written nowhere.

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io/fs"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/diskreport"
)

// geomMesh is the kernel's text.
type geomMesh struct {
	Classes []struct {
		Name  string `xml:"name"`
		Geoms []struct {
			Name   string `xml:"name"`
			Config struct {
				Flags     string `xml:"Flags"`
				Cipher    string `xml:"EncryptionAlgorithm"`
				Check     string `xml:"AuthenticationAlgorithm"`
				KeyLength int    `xml:"KeyLength"`
			} `xml:"config"`
			Consumers []struct {
				Provider struct {
					Ref string `xml:"ref,attr"`
				} `xml:"provider"`
			} `xml:"consumer"`
			Providers []geomProvider `xml:"provider"`
		} `xml:"geom"`
	} `xml:"class"`
}

// geomProvider is a disk, a partition or a volume, with its name in /dev.
type geomProvider struct {
	ID         string `xml:"id,attr"`
	Name       string `xml:"name"`
	Size       int64  `xml:"mediasize"`
	SectorSize int64  `xml:"sectorsize"`
	under      string // for a label: the provider it is another name of
}

// lastSector reads the last sector of a provider.
type lastSector func(provider geomProvider) ([]byte, error)

// readGELI finds the volumes in the kernel's text.
func readGELI(text []byte, read lastSector) (Result, error) {
	mesh, result := geomMesh{}, Result{}
	if err := xml.Unmarshal(text, &mesh); err != nil {
		return result, err
	}
	providers, order := map[string]geomProvider{}, []string{}
	for _, class := range mesh.Classes {
		for _, geom := range class.Geoms {
			for _, provider := range geom.Providers {
				if class.Name == "LABEL" && len(geom.Consumers) == 1 {
					provider.under = geom.Consumers[0].Provider.Ref
				}
				providers[provider.ID] = provider
				order = append(order, provider.ID)
			}
		}
	}
	// itself follows a label ("gpt/data") to what it names, if that ends at the same place:
	// both then have the same last sector.
	itself := func(id string) string {
		for range 10 {
			provider := providers[id]
			below, known := providers[provider.under]
			if !known || below.Size != provider.Size {
				break
			}
			id = below.ID
		}
		return id
	}

	seen := map[string]bool{} // open volumes and what they are on
	for _, class := range mesh.Classes {
		if class.Name != "ELI" {
			continue
		}
		for _, geom := range class.Geoms {
			for _, provider := range geom.Providers {
				seen[provider.ID] = true
			}
			if len(geom.Consumers) == 0 {
				continue
			}
			on := geom.Consumers[0].Provider.Ref
			seen[itself(on)] = true
			volume := Volume{Device: "/dev/" + strings.TrimSuffix(geom.Name, ".eli"), MappedAs: geom.Name, Format: diskreport.GELI,
				Cipher: geom.Config.Cipher, Check: geom.Config.Check, KeyBits: geom.Config.KeyLength}
			method := Method{Type: MethodPassphrase}
			if slices.Contains(strings.Split(geom.Config.Flags, ", "), "ONETIME") {
				method.Type = MethodRandom
			} else if sector, err := read(providers[on]); err == nil {
				if metadata, found := geliMetadata(sector); found {
					method.Detail = metadata.unlock()
				}
			}
			volume.Unlock = []Method{method}
			result.Volumes = append(result.Volumes, volume)
		}
	}

	for _, id := range order {
		provider := providers[id]
		if seen[id] || itself(id) != id || provider.Size <= 0 {
			continue // no medium in the drive has size 0
		}
		sector, err := read(provider)
		if errors.Is(err, fs.ErrPermission) {
			result.Unreadable++
		}
		if err != nil {
			continue
		}
		// The size tells a partition's metadata from that of the disk that ends with it.
		metadata, found := geliMetadata(sector)
		if !found || metadata.size != 0 && metadata.size != uint64(provider.Size) {
			continue
		}
		result.Volumes = append(result.Volumes, Volume{Device: "/dev/" + provider.Name, Format: diskreport.GELI, Cipher: metadata.cipher, Check: metadata.check,
			KeyBits: metadata.keyBits, Unlock: []Method{{Type: MethodPassphrase, Detail: metadata.unlock()}}})
	}
	slices.SortFunc(result.Volumes, func(a, b Volume) int { return strings.Compare(a.Device, b.Device) })
	return result, nil
}

// geliHeader is what counts of a volume's metadata.
type geliHeader struct {
	cipher, check string // as the kernel names them
	keyBits       int
	size          uint64
	rounds        int32
}

// unlock says what the volume opens with.
func (h geliHeader) unlock() string {
	switch {
	case h.rounds < 0:
		return "key file"
	case h.rounds == 0:
		return "passphrase, without PBKDF2"
	}
	return "passphrase, PBKDF2"
}

// The numbers of the kernel's cryptography (sys/opencrypto/cryptodev.h) that GELI uses, and
// the names it gives them.
var (
	geliCiphers = map[uint16]string{2: "3DES-CBC", 3: "Blowfish-CBC", 11: "AES-CBC", 16: "NULL", 21: "CAMELLIA-CBC", 22: "AES-XTS"}
	geliChecks  = map[uint16]string{6: "HMAC/MD5", 7: "HMAC/SHA1", 8: "HMAC/RIPEMD160", 18: "HMAC/SHA256", 19: "HMAC/SHA384", 20: "HMAC/SHA512"}
)

// geliAuthFlag says that a volume checks its data.
const geliAuthFlag = 0x10

// geliMetadata reads the metadata, and says whether there is any.
func geliMetadata(sector []byte) (geliHeader, bool) {
	const salt, keys = 64, 2 * (64 + 64 + 64)
	if !bytes.HasPrefix(sector, append([]byte("GEOM::ELI"), 0, 0, 0, 0, 0, 0, 0)) || len(sector) < 512 {
		return geliHeader{}, false
	}
	number := binary.LittleEndian
	version, at := number.Uint32(sector[16:]), 28
	header := geliHeader{keyBits: int(number.Uint16(sector[26:]))}
	if version > 0 {
		if number.Uint32(sector[20:])&geliAuthFlag != 0 {
			header.check = geliChecks[number.Uint16(sector[28:])]
		}
		at = 30
	}
	header.size = number.Uint64(sector[at:])
	header.rounds = int32(number.Uint32(sector[at+13:])) // after the sector size and the number of keys
	end := at + 17 + salt + keys
	if sum := md5.Sum(sector[:end]); !bytes.Equal(sum[:], sector[end:end+md5.Size]) {
		return geliHeader{}, false // left over, or damaged
	}
	cipher := number.Uint16(sector[24:])
	header.cipher = geliCiphers[cipher]
	if header.cipher == "" {
		header.cipher = "unknown"
	}
	return header, true
}
