package diskcrypt

// Fuzz tests: they feed the reading of LUKS disk-encryption headers with
// random changes of real-shaped ones, to find input that makes it crash
// (a "panic"), hang or use too much memory. A disk can hold anything.
//
// "go test" runs each fuzz test only on its starting inputs (and on any
// input saved in testdata/fuzz after an earlier find). To search for new
// problems, run one test at a time, for example:
//
//	go test ./internal/scan/host/collectors/disk/diskcrypt -run '^$' -fuzz '^FuzzLUKSHeader$' -fuzztime 5m

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// FuzzLUKSHeader checks readHeader, as the scan calls it for each
// partition, on a file holding the fuzzed bytes.
func FuzzLUKSHeader(f *testing.F) {
	// LUKS2: a JSON header with a Clevis (Tang) and a TPM token.
	tang := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ECDH-ES","epk":{"crv":"P-521"},"clevis":{"pin":"tang"}}`))
	f.Add(luks2Image(`{"keyslots":{"0":{"type":"luks2","key_size":64,"kdf":{"type":"argon2id"}},
		"1":{"type":"luks2","key_size":64,"kdf":{"type":"pbkdf2"}}},
		"tokens":{"0":{"type":"clevis","keyslots":["1"],"jwe":{"protected":"` + tang + `"}},"1":{"type":"systemd-tpm2","keyslots":["0"]}},
		"segments":{"0":{"type":"crypt","encryption":"aes-xts-plain64"}}}`))
	// LUKS1: a fixed layout.
	old := make([]byte, 4096)
	copy(old, magic)
	binary.BigEndian.PutUint16(old[6:], 1)
	copy(old[8:], "aes")
	copy(old[40:], "cbc-essiv:sha256")
	copy(old[72:], "sha1")
	binary.BigEndian.PutUint32(old[104:], 16) // data starts at sector 16: a luksmeta area
	binary.BigEndian.PutUint32(old[108:], 32)
	binary.BigEndian.PutUint32(old[208:], 0x00AC71F3)
	f.Add(old)

	path := filepath.Join(f.TempDir(), "partition")
	f.Fuzz(func(t *testing.T, disk []byte) {
		if err := os.WriteFile(path, disk, 0o600); err != nil {
			t.Fatal(err)
		}
		readHeader(path)
	})
}

// FuzzBitLocker checks the reading of what the PowerShell script that asks
// Windows about BitLocker prints.
func FuzzBitLocker(f *testing.F) {
	f.Add([]byte(`{"volumes":[{"drive":"C:","protection":1,"conversion":1,"method":6,"protectors":[{"type":3},{"type":7}]}]}`))
	f.Add([]byte(`{"failed":"AccessDenied"}`))
	f.Fuzz(func(t *testing.T, output []byte) {
		parseBitLocker(output)
	})
}
