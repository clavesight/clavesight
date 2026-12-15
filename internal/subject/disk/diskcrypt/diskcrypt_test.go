package diskcrypt

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// luks2Image makes the start of a LUKS2 volume with the given JSON.
func luks2Image(text string) []byte {
	image := make([]byte, 16384)
	copy(image, magic)
	binary.BigEndian.PutUint16(image[6:], 2)
	binary.BigEndian.PutUint64(image[8:], 16384)
	copy(image[4096:], text)
	return image
}

func TestRead(t *testing.T) {
	tang := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ECDH-ES","epk":{"crv":"P-521"},"clevis":{"pin":"tang"}}`))
	header := `{"keyslots":{"0":{"type":"luks2","key_size":64,"kdf":{"type":"argon2id"}},
		"1":{"type":"luks2","key_size":64,"kdf":{"type":"pbkdf2"}},"2":{"type":"luks2","key_size":64,"kdf":{"type":"pbkdf2"}}},
		"tokens":{"0":{"type":"clevis","keyslots":["1"],"jwe":{"protected":"` + tang + `"}},"1":{"type":"systemd-tpm2","keyslots":["2"]}},
		"segments":{"0":{"type":"crypt","encryption":"aes-xts-plain64"}}}`

	old := make([]byte, 4096)
	copy(old, magic)
	binary.BigEndian.PutUint16(old[6:], 1)
	copy(old[8:], "aes")
	copy(old[40:], "cbc-essiv:sha256")
	copy(old[72:], "sha1")
	binary.BigEndian.PutUint32(old[108:], 32)
	binary.BigEndian.PutUint32(old[208:], 0x00AC71F3)

	root := t.TempDir()
	write := func(path string, contents []byte) {
		path = filepath.Join(root, path)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, contents, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("proc/partitions", []byte("major minor  #blocks  name\n\n 8 1 100 sda1\n 8 2 100 sda2\n 8 3 100 sda3\n"))
	write("dev/sda1", make([]byte, 8192)) // not encrypted
	write("dev/sda2", luks2Image(header))
	write("dev/sda3", old)
	write("sys/block/dm-0/dm/uuid", []byte("CRYPT-LUKS2-abc-data\n"))
	write("sys/block/dm-0/dm/name", []byte("data\n"))
	write("sys/block/dm-0/slaves/sda2", nil)

	result, err := Read(root)
	if err != nil || len(result.Volumes) != 2 {
		t.Fatalf("%v %+v", err, result)
	}
	v := result.Volumes[0]
	if v.MappedAs != "data" || v.Cipher != "aes-xts-plain64" || v.KeyBits != 512 || len(v.Unlock) != 3 {
		t.Errorf("%+v", v)
	}
	if v.Unlock[0].Type != MethodTang || !v.Unlock[0].PublicKey || v.Unlock[0].Primitive != "P-521" ||
		v.Unlock[1].Type != MethodTPM || v.Unlock[2].Detail != "argon2id" {
		t.Errorf("unlock: %+v", v.Unlock)
	}
	if v := result.Volumes[1]; v.Format != "LUKS1" || v.Cipher != "aes-cbc-essiv:sha256" || v.KeyBits != 256 || len(v.Unlock) != 1 {
		t.Errorf("%+v", v)
	}
}

// A combination needing two shares is not opened by breaking Tang alone.
func TestSharesNeeded(t *testing.T) {
	jwe := func(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }
	shares := `"` + jwe(`{"clevis":{"pin":"tang"}}`) + `.x","` + jwe(`{"clevis":{"pin":"tpm2"}}`) + `.x"`
	for threshold, exposed := range map[string]bool{"1": true, "2": false} {
		methods := clevisMethods(jwe(`{"clevis":{"pin":"sss","sss":{"t":`+threshold+`,"jwe":[`+shares+`]}}}`), 0)
		if len(methods) != 2 || methods[0].PublicKey != exposed {
			t.Errorf("t=%s: %+v", threshold, methods)
		}
	}
}
