package diskcrypt

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io/fs"
	"strings"
	"testing"
)

// realGELI is the last sector of a real volume (FreeBSD 15.1; made for this test and deleted):
// "geli init -a HMAC/SHA256 -s 4096 -P -K key".
const realGELI = "R0VPTTo6RUxJAAAAAAAAAAcAAAAQAgAAFgCAABIAAABAAQAAAAAAEAAAAf////8ySvCLPvxC+69eAFe94PYikB+tfpYDhAtI4/t41fmNsYIvvlVIQ5CZ3khYhpnSJhgzdfnZjok04GuhL9QVKX3LM9dgQDvIuDY7YXTnwRfxH82zZtEAIr0CG7WDpMCfZh6CmknKPu2JNsJSMEDkJRX+7anEQ4+JFBgcLnDO0He98jfKK9g5vUEwwoGEXozxW9GSDC/z0LOnSQmIQoVSfqSw4uAY6hjpwFnGyY/yRYT6Rgdd0JBByhcvuMGZcuNRq9NpBviwzqke+JNQrdrCw1BKB02nzNhUJyRgzTaDdV6bzUauRaWeWPjt9zkNb98W5e/TbWYDu/HGMFbwbfngx5A5EEpVpWuC7FlhbBDHIFPYllmKWMwZXN+R99K32zxDOMbLRk5mKvegWIQOTxQBDF9uZvONVMR+FO816xvTTB9pp/1m4385gTKAVR/0OCg7uuzRPhD4ek8YMVgbos4JQTgsN/KyfBf6eJD5h0XvQKL7E/wqLVaoZwvRGH2tu0eC3E9U3mDweV74UJv0NBcun8lz87rCrefS2u5jorZ50y9EUj9z9G8smlD3pZXXcs1MlMoTbZr2LDwqQlDC+UdcNyOhE/xUnEc0LybIWUAKzOyyuQA="

// geliSector makes a last sector.
func geliSector(version, flags uint32, cipher, bits, check uint16, size uint64, rounds int32) []byte {
	sector := make([]byte, 16, 4096)
	copy(sector, "GEOM::ELI")
	order := binary.LittleEndian
	sector = order.AppendUint32(sector, version)
	sector = order.AppendUint32(sector, flags)
	sector = order.AppendUint16(sector, cipher)
	sector = order.AppendUint16(sector, bits)
	if version > 0 {
		sector = order.AppendUint16(sector, check)
	}
	sector = order.AppendUint64(sector, size)
	sector = order.AppendUint32(sector, 512)
	sector = append(sector, 1)
	sector = order.AppendUint32(sector, uint32(rounds))
	sector = append(sector, make([]byte, 64+2*192)...)
	sum := md5.Sum(sector)
	return append(sector, sum[:]...)[:4096]
}

func TestGELIMetadata(t *testing.T) {
	t.Parallel()
	real, err := base64.StdEncoding.DecodeString(realGELI)
	if err != nil {
		t.Fatal(err)
	}
	damaged := append([]byte{}, real...)
	damaged[24] = 11
	for name, test := range map[string]struct {
		sector []byte
		want   string
	}{
		"real":              {real, "AES-XTS HMAC/SHA256 128 20971520 key file"},
		"passphrase":        {geliSector(7, 2, 11, 256, 0, 1000, 5), "AES-CBC  256 1000 passphrase, PBKDF2"},
		"no rounds":         {geliSector(7, 0, 21, 192, 18, 1000, 0), "CAMELLIA-CBC  192 1000 passphrase, without PBKDF2"},
		"first version":     {geliSector(0, 0, 3, 128, 0, 1000, 5), "Blowfish-CBC  128 1000 passphrase, PBKDF2"},
		"a cipher to come":  {geliSector(7, 0, 99, 256, 0, 1000, 5), "unknown  256 1000 passphrase, PBKDF2"},
		"damaged":           {damaged, ""},
		"cut off":           {real[:100], ""},
		"nothing":           {make([]byte, 512), ""},
		"another of GEOM's": {append([]byte("GEOM::LABEL"), make([]byte, 600)...), ""},
	} {
		got := ""
		if header, found := geliMetadata(test.sector); found {
			got = fmt.Sprintf("%s %s %d %d %s", header.cipher, header.check, header.keyBits, header.size, header.unlock())
		}
		if got != test.want {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}

// geom writes the part of the kernel's text about one name, in the form of FreeBSD 15.1's.
// It has the name, the size and the id of what it is on ("" for a disk).
func geom(name string, size int, on, config string) string {
	text := `<geom id="g-` + name + `"><class ref="c"/><name>` + name + `</name><rank>2</rank><config>` + config + `</config>`
	if on != "" {
		text += `<consumer id="u-` + name + `"><geom ref="g-` + name + `"/><provider ref="` + on + `"/><mode>r1w1e1</mode><config></config></consumer>`
	}
	return text + fmt.Sprintf(`<provider id="%s"><geom ref="g-%s"/><mode>r0w0e0</mode><name>%s</name><mediasize>%d</mediasize><sectorsize>512</sectorsize><config></config></provider></geom>`, name, name, name, size)
}

func class(name string, geoms ...string) string {
	return `<class id="c"><name>` + name + `</name>` + strings.Join(geoms, "") + `</class>`
}

const geliConfig = `<KeysTotal>1</KeysTotal><Flags>%s</Flags><Version>7</Version><KeyLength>%d</KeyLength><EncryptionAlgorithm>%s</EncryptionAlgorithm><State>ACTIVE</State>`

func TestReadGELI(t *testing.T) {
	t.Parallel()
	text := "<mesh>" +
		class("ELI",
			geom("ada0p3.eli", 5000, "ada0p3", fmt.Sprintf(geliConfig, "BOOT, AUTORESIZE", 256, "AES-XTS")),
			geom("gpt/swap.eli", 900, "gpt/swap", fmt.Sprintf(geliConfig, "ONETIME, AUTORESIZE", 128, "AES-XTS")),
			geom("md2.eli", 900, "md2", "<AuthenticationAlgorithm>HMAC/SHA256</AuthenticationAlgorithm>"+fmt.Sprintf(geliConfig, "AUTH", 128, "AES-XTS"))) +
		class("LABEL", geom("gpt/swap", 1000, "ada0p2", ""), geom("gpt/data", 7000, "ada1p1", ""), geom("label/short", 6999, "ada2", "")) +
		class("PART", geom("ada0p2", 1000, "ada0", ""), geom("ada0p3", 5512, "ada0", ""), geom("ada1p1", 7000, "ada1", "")) +
		class("DISK", geom("ada0", 9000, "", ""), geom("ada1", 7100, "", ""), geom("ada2", 7000, "", ""), geom("cd0", 0, "", ""), geom("md2", 1000, "", "")) +
		class("DEV", `<geom id="d"><name>ada0</name><consumer id="x"><provider ref="ada0"/></consumer></geom>`) + "</mesh>"
	sectors := map[string][]byte{
		"ada0p3":      geliSector(7, 2, 22, 256, 0, 5512, 100),
		"ada1p1":      geliSector(7, 0, 11, 128, 0, 7000, -1),
		"ada1":        geliSector(7, 0, 11, 128, 0, 7000, -1), // the partition's, which ends where the disk does
		"label/short": geliSector(5, 0x10, 22, 128, 18, 6999, 100),
	}
	for name, test := range map[string]struct {
		refused    bool
		want       string
		unreadable int
	}{
		"root": {false, "/dev/ada0p3 ada0p3.eli AES-XTS  256 passphrase or key file (passphrase, PBKDF2)\n" +
			"/dev/ada1p1  AES-CBC  128 passphrase or key file (key file)\n" +
			"/dev/gpt/swap gpt/swap.eli AES-XTS  128 random key, new each time ()\n" +
			"/dev/label/short  AES-XTS HMAC/SHA256 128 passphrase or key file (passphrase, PBKDF2)\n" +
			"/dev/md2 md2.eli AES-XTS HMAC/SHA256 128 passphrase or key file ()\n", 0},
		"another user": {true, "/dev/ada0p3 ada0p3.eli AES-XTS  256 passphrase or key file ()\n" +
			"/dev/gpt/swap gpt/swap.eli AES-XTS  128 random key, new each time ()\n" +
			"/dev/md2 md2.eli AES-XTS HMAC/SHA256 128 passphrase or key file ()\n", 5}, // ada0, ada1 and its partition, ada2, label/short
	} {
		result, err := readGELI([]byte(text), func(provider geomProvider) ([]byte, error) {
			if test.refused {
				return nil, fs.ErrPermission
			}
			if sector, found := sectors[provider.Name]; found {
				return sector, nil
			}
			return make([]byte, 512), nil
		})
		got := ""
		for _, v := range result.Volumes {
			got += fmt.Sprintf("%s %s %s %s %d %s (%s)\n", v.Device, v.MappedAs, v.Cipher, v.Check, v.KeyBits, v.Unlock[0].Type, v.Unlock[0].Detail)
		}
		if err != nil || got != test.want || result.Unreadable != test.unreadable {
			t.Errorf("%s: %v, %d not readable, got\n%swant\n%s", name, err, result.Unreadable, got, test.want)
		}
	}
	if _, err := readGELI([]byte("<mesh><class>"), nil); err == nil {
		t.Error("a text that is cut off gave no error")
	}
}

// FuzzGELI reads a last sector, and the kernel's text, of random bytes.
func FuzzGELI(f *testing.F) {
	f.Add(geliSector(7, 0x10, 22, 128, 18, 1000, 5))
	f.Add([]byte("<mesh>" + class("LABEL", geom("a", 1, "b", ""), geom("b", 1, "a", "")) + "</mesh>")) // names of each other
	f.Fuzz(func(t *testing.T, data []byte) {
		geliMetadata(data)
		_, _ = readGELI(data, func(geomProvider) ([]byte, error) { return data, nil })
	})
}
