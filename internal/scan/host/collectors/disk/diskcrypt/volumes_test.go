package diskcrypt

import (
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// diskFile writes a file under a made-up root folder.
func diskFile(t *testing.T, root, path string, contents []byte) string {
	t.Helper()
	path = filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// luks1Image makes the start of a LUKS1 volume with so many key slots in use,
// whose data starts at a sector, and with an area after the header.
func luks1Image(slots int, dataSector uint32, area string) []byte {
	image := make([]byte, 4096, 4096+len(area))
	copy(image, magic)
	binary.BigEndian.PutUint16(image[6:], 1)
	copy(image[8:], "aes")
	copy(image[40:], "xts-plain64")
	copy(image[72:], "sha256")
	binary.BigEndian.PutUint32(image[104:], dataSector)
	binary.BigEndian.PutUint32(image[108:], 64)
	for slot := range slots {
		binary.BigEndian.PutUint32(image[208+48*slot:], 0x00AC71F3)
	}
	return append(image, area...)
}

// words writes a volume in a line.
func words(v Volume) string {
	line := fmt.Sprintf("%s %q %s %s/%d", v.Device, v.MappedAs, v.Format, v.Cipher, v.KeyBits)
	for _, m := range v.Unlock {
		line += "; " + m.Type
	}
	return line + "; unread: " + v.Unread
}

// Which disks are listed, and what is said of one that cannot be read.
func TestReadDisks(t *testing.T) {
	root := t.TempDir()
	diskFile(t, root, "proc/partitions", []byte("major minor  #blocks  name\n\n"+
		"8 1 9 sdz1\n8 2 9 sdb1\n8 3 9 sdb2\n8 4 9 sdc1\n1 0 9 ram0\n8 5 9 sdd1\n8 6 9 sde1\n8 7 9 sdf1\n8 8 9 gone\nodd line\n"))
	small := `{"segments":{"0":{"encryption":"aes-xts-plain64"}}}`
	diskFile(t, root, "dev/sdz1", luks2Image(small))
	diskFile(t, root, "dev/ram0", luks2Image(small)) // memory, not a disk
	diskFile(t, root, "dev/sdb1", make([]byte, 8192))
	diskFile(t, root, "dev/sdb2", make([]byte, 8192))
	diskFile(t, root, "dev/sdc1", []byte("short"))
	tooLarge := luks2Image(small)
	binary.BigEndian.PutUint64(tooLarge[8:], maxHeader+1)
	diskFile(t, root, "dev/sdd1", tooLarge)
	// The kernel's list of what is open: sdb1 has its header elsewhere
	// (cryptsetup --header, seen on AlmaLinux 10).
	for number, mapping := range []struct{ uuid, under string }{
		{"CRYPT-LUKS2-0123-data", "sdb1"},
		{"LVM-abc-def-ghi", "sdb2"},
		{"CRYPT-PLAIN-swap", "sdb2"},
		{"CRYPT-LUKS2", "sdb2"},
		{"OTHER-LUKS2-0123-x", "sdb2"},
	} {
		folder := fmt.Sprintf("sys/block/dm-%d/", number)
		diskFile(t, root, folder+"dm/uuid", []byte(mapping.uuid+"\n"))
		diskFile(t, root, folder+"dm/name", []byte("data\n"))
		diskFile(t, root, folder+"slaves/"+mapping.under, nil)
	}
	diskFile(t, root, "sys/block/dm-9/slaves/sdb2", nil) // says nothing of itself

	result, err := Read(root)
	if err != nil || result.Unreadable != 0 {
		t.Errorf("%v, %d not readable", err, result.Unreadable)
	}
	got := []string{}
	for _, v := range result.Volumes {
		got = append(got, words(v))
	}
	want := []string{
		`/dev/sdb1 "data" LUKS2 /0; unread: its header is not on this disk (it is kept elsewhere, or damaged)`,
		`/dev/sdd1 "" LUKS2 /0; unread: the header's size is not believable`,
		`/dev/sdz1 "" LUKS2 aes-xts-plain64/0; unread: `,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if _, err := Read(t.TempDir()); err == nil {
		t.Error("no list of partitions: no error")
	}
}

// Without root the disks cannot be read, but the kernel says which volumes
// are open.
func TestReadDisksWithoutRoot(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs a file this user may not read")
	}
	root := t.TempDir()
	diskFile(t, root, "proc/partitions", []byte("8 1 9 sda1\n8 2 9 sda2\n8 3 9 sda3\n"))
	for _, name := range []string{"sda1", "sda2", "sda3"} {
		os.Chmod(diskFile(t, root, "dev/"+name, make([]byte, 8192)), 0)
	}
	diskFile(t, root, "sys/block/dm-0/dm/uuid", []byte("CRYPT-LUKS1-0123-home\n"))
	diskFile(t, root, "sys/block/dm-0/dm/name", []byte("home\n"))
	diskFile(t, root, "sys/block/dm-0/slaves/sda2", nil)
	result, err := Read(root)
	if err != nil || result.Unreadable != 2 || len(result.Volumes) != 1 {
		t.Fatalf("%v %+v", err, result)
	}
	if got, want := words(result.Volumes[0]), `/dev/sda2 "home" LUKS1 /0; unread: the disk cannot be read without root`; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// Every form of header.
func TestReadHeader(t *testing.T) {
	size := func(n uint64) []byte {
		image := luks2Image(`{}`)
		binary.BigEndian.PutUint64(image[8:], n)
		return image
	}
	version3 := luks2Image(`{}`)
	version3[7] = 3
	const pass, meta = "; passphrase or key file", "; other"
	for name, test := range map[string]struct {
		image []byte
		want  string // "" if it is not a volume
		fails bool
	}{
		"LUKS1":                        {luks1Image(1, 8, ""), "LUKS1 aes-xts-plain64/512" + pass, false},
		"no key slot":                  {luks1Image(0, 8, ""), "LUKS1 aes-xts-plain64/512", false},
		"two key slots":                {luks1Image(2, 8, ""), "LUKS1 aes-xts-plain64/512" + pass + meta, false},
		"all eight key slots":          {luks1Image(8, 8, ""), "LUKS1 aes-xts-plain64/512" + pass + meta, false},
		"luksmeta, cut short":          {luks1Image(1, 16, "...LUKSMETA"), "LUKS1 aes-xts-plain64/512" + meta, false},
		"luksmeta with nothing in it":  {luks1Image(1, 16, "LUKSMETA"+strings.Repeat("\x00", 8+8*32)), "LUKS1 aes-xts-plain64/512" + pass, false},
		"luksmeta of another program":  {luks1Image(1, 16, "LUKSMETA"+strings.Repeat("\x00", 8)+strings.Repeat("x", 32)), "LUKS1 aes-xts-plain64/512" + meta, false},
		"luksmeta, data past its end":  {luks1Image(1, 16, "LUKSMETA"+strings.Repeat("\x00", 8)+string(clevisID)+strings.Repeat("\xff", 16)), "LUKS1 aes-xts-plain64/512" + meta, false},
		"luksmeta, slot not in use":    {luks1Image(1, 16, "LUKSMETA"+strings.Repeat("\x00", 8+32)+string(clevisID)+strings.Repeat("\xff", 16+6*32)), "LUKS1 aes-xts-plain64/512" + pass, false},
		"nothing in the area":          {luks1Image(1, 16, "..."), "LUKS1 aes-xts-plain64/512" + pass, false},
		"the name is in the data":      {luks1Image(1, 8, "LUKSMETA"), "LUKS1 aes-xts-plain64/512" + pass, false},
		"data starts at 4 MiB":         {luks1Image(1, maxHeader/512, "LUKSMETA"), "LUKS1 aes-xts-plain64/512" + meta, false},
		"data starts too far in":       {luks1Image(1, maxHeader/512+1, "LUKSMETA"), "LUKS1 aes-xts-plain64/512" + pass, false},
		"LUKS2":                        {luks2Image(`{"segments":{"0":{"encryption":"aes-xts-plain64"}}}`), "LUKS2 aes-xts-plain64/0", false},
		"LUKS2, not JSON":              {luks2Image(`{"segm`), "LUKS2 /0", true},
		"LUKS2, header of no size":     {size(4096), "LUKS2 /0", true},
		"LUKS2, header too large":      {size(maxHeader + 1), "LUKS2 /0", true},
		"LUKS2, header past the end":   {size(16385), "LUKS2 /0", true},
		"a version not known":          {version3, "", false},
		"not encrypted":                {make([]byte, 4096), "", false},
		"smaller than any LUKS volume": {magic, "", true},
	} {
		volume, found, err := readHeader(diskFile(t, t.TempDir(), "disk", test.image))
		got := ""
		if found {
			got = strings.TrimSuffix(strings.TrimPrefix(words(volume), ` "" `), "; unread: ")
		}
		if got != test.want || (err != nil) != test.fails {
			t.Errorf("%s: %q, %v; want %q", name, got, err, test.want)
		}
	}
	if _, _, err := readHeader(filepath.Join(t.TempDir(), "gone")); err == nil {
		t.Error("no such disk: no error")
	}
}

// jweOf is the first part of Clevis's description of a pin.
func jweOf(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }

// combined is a Clevis "sss" pin of these shares, of which some are needed.
func combined(needed int, shares ...string) string {
	return jweOf(fmt.Sprintf(`{"clevis":{"pin":"sss","sss":{"t":%d,"jwe":["%s.x"]}}}`, needed, strings.Join(shares, `.x","`)))
}

// What each kind of token unlocks with.
func TestTokenMethods(t *testing.T) {
	tang, chip := jweOf(`{"epk":{"crv":"P-521"},"clevis":{"pin":"tang"}}`), jweOf(`{"clevis":{"pin":"tpm2"}}`)
	deep := tang
	for range 4 {
		deep = combined(1, deep)
	}
	clevis := func(protected string) token {
		made := token{Type: "clevis"}
		made.JWE.Protected = protected
		return made
	}
	const share, unread = ` (one share of a combined "sss" unlock)`, "other/Clevis, settings not understood/unknown"
	const tangShare, chipShare = "network unlock (Clevis and Tang)/elliptic curve P-521" + share, "TPM/through Clevis" + share
	const tooFew = ": 2 shares are needed, so breaking public keys is not enough"
	for name, test := range map[string]struct {
		token token
		want  string
	}{
		"TPM":              {token{Type: "systemd-tpm2"}, "TPM/"},
		"FIDO2":            {token{Type: "systemd-fido2"}, "FIDO2 token/"},
		"recovery key":     {token{Type: "systemd-recovery"}, "recovery key/"},
		"smart card":       {token{Type: "systemd-pkcs11"}, "smart card (PKCS #11)/an RSA or elliptic curve key/public"},
		"another":          {token{Type: "acme"}, "other/token of type acme/unknown"},
		"Tang":             {clevis(tang), "network unlock (Clevis and Tang)/elliptic curve P-521/public"},
		"Tang, padded":     {clevis(tang + "=="), "network unlock (Clevis and Tang)/elliptic curve P-521/public"},
		"Clevis, TPM":      {clevis(chip), "TPM/through Clevis"},
		"not Base64":       {clevis("***"), unread},
		"not JSON":         {clevis(jweOf("{")), unread},
		"a pin not known":  {clevis(jweOf(`{"clevis":{"pin":"x"}}`)), unread},
		"no shares":        {clevis(jweOf(`{"clevis":{"pin":"sss"}}`)), unread},
		"one of two":       {clevis(combined(1, tang, chip)), tangShare + "/public, " + chipShare},
		"two of two":       {clevis(combined(2, tang, chip)), tangShare + tooFew + ", " + chipShare},
		"two Tang servers": {clevis(combined(2, tang, tang)), tangShare + "/public, " + tangShare + "/public"},
		// Two Tang servers in one share are one share.
		"a combination in a combination": {clevis(combined(2, chip, combined(1, tang, tang))),
			chipShare + ", " + tangShare + tooFew + ", " + tangShare + tooFew},
		"too deep": {clevis(deep), "other/Clevis, settings not understood" + share + "/unknown"},
	} {
		got := []string{}
		for _, m := range tokenMethods(test.token) {
			line := m.Type + "/" + m.Detail
			if m.PublicKey {
				line += "/public"
			}
			if m.Unknown {
				line += "/unknown"
			}
			got = append(got, line)
		}
		if strings.Join(got, ", ") != test.want {
			t.Errorf("%s:\ngot  %s\nwant %s", name, strings.Join(got, ", "), test.want)
		}
	}
}

// Key slots: those a token opens, those that hold no key of the volume, and
// tokens that open nothing or cannot be read.
func TestKeySlots(t *testing.T) {
	volume, err := readLUKS2([]byte(`{"keyslots":{"0":{"type":"luks2","key_size":32,"kdf":{"type":"argon2id"}},"1":{"type":"luks2","key_size":32,"kdf":{"type":"argon2id"}},
		"2":{"type":"luks2","key_size":32},"3":{"type":"reencrypt","key_size":1}},
		"tokens":{"0":{"type":"systemd-fido2","keyslots":[]},"1":"text","2":{"type":"systemd-recovery","keyslots":["2"]}},
		"segments":{"0":{"encryption":"aes-cbc-plain64"}}}`))
	if got, want := words(volume), ` "" LUKS2 aes-cbc-plain64/256; recovery key; passphrase or key file; unread: `; err != nil || got != want {
		t.Errorf("%v\ngot  %s\nwant %s", err, got, want)
	}
}

// A real LUKS1 volume with a passphrase, Tang, and an "sss" of one Tang server (luksmeta 11,
// Clevis 25, Fedora 45), its key material replaced by zeros.
func TestLUKS1WithClevis(t *testing.T) {
	file, err := os.Open("testdata/luks1-clevis.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	unpacked, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	image, err := io.ReadAll(unpacked)
	if err != nil {
		t.Fatal(err)
	}
	volume, found, err := readHeader(diskFile(t, t.TempDir(), "disk", image))
	if !found || err != nil || len(volume.Unlock) != 3 {
		t.Fatalf("%v %v %+v", found, err, volume)
	}
	if first := volume.Unlock[0]; first.Type != MethodPassphrase || first.Unknown {
		t.Errorf("the passphrase: %+v", first)
	}
	for _, m := range volume.Unlock[1:] {
		if m.Type != MethodTang || !m.PublicKey || m.Unknown || m.Primitive != "P-521" {
			t.Errorf("network unlock: %+v", m)
		}
	}
}
