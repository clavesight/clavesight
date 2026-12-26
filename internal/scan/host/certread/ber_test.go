package certread

import (
	"bytes"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Two real files in BER, made for these tests with throwaway keys: a keystore by
// AlmaLinux 10's pk12util (NSS), with the password "pass123", and a signed message with its
// certificate by "openssl cms -sign -nodetach -stream" (3.5).
func TestBERFiles(t *testing.T) {
	store, err := readTestStore(t, "nss-ber.p12", "pass123")
	if err != nil || len(store.Certificates) != 1 || store.Certificates[0].Subject.CommonName != "nss.example" || store.PrivateKeys != 1 {
		t.Errorf("with the password: %v, %d certificates, %d keys", err, len(store.Certificates), store.PrivateKeys)
	}
	if _, err := readTestStore(t, "nss-ber.p12", ""); !errors.Is(err, ErrEncrypted) {
		t.Errorf("without the password: %v", err)
	}
	if _, err := readTestStore(t, "nss-ber.p12", "other"); !errors.Is(err, ErrWrongPassword) {
		t.Errorf("with another password: %v", err)
	}
	message, err := os.ReadFile(filepath.Join("testdata", "openssl-streamed.p7b"))
	if err != nil {
		t.Fatal(err)
	}
	found, bad, err := ReadPKCS7(message)
	if err != nil || bad != 0 || len(found) != 1 || found[0].Subject.CommonName != "ber.example" {
		t.Errorf("the message: %v, %d bad, %d certificates", err, bad, len(found))
	}
}

func TestToDER(t *testing.T) {
	long := strings.Repeat("ab", 200)
	for from, want := range map[string]string{
		"3003020105":                          "3003020105",                          // DER already
		"30800201050000":                      "3003020105",                          // an open length
		"30800201050000ffff":                  "3003020105",                          // and something after it
		"3005308002010500":                    "3005308002010500",                    // cut short
		"3007308002010500000500":              "30053003020105",                      // something after a closed one
		"300730800201050000":                  "30053003020105",                      // inside a closed one
		"30800000":                            "3000",                                // empty
		"24800402aabb0401cc0000":              "0403aabbcc",                          // a string in pieces
		"248002010500000000":                  "248002010500000000",                  // of something else
		"2480248004010100000401020000":        "04020102",                            // in pieces of pieces
		"30800481c8" + long + "0000":          "3081cb0481c8" + long,                 // a longer one
		"3080040300800000" + "00":             "3005040300" + "8000",                 // 0x80 inside a string
		"0480000000":                          "0480000000",                          // open, though not a structure
		"1f8000":                              "1f8000",                              // a tag of several bytes
		strings.Repeat("3080", maxBERDepth+2): strings.Repeat("3080", maxBERDepth+2), // too deep
	} {
		in, err := hex.DecodeString(from)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(toDER(in)); got != want {
			t.Errorf("%.60s: %.60s, want %.60s", from, got, want)
		}
	}
	// Lengths of one to three bytes.
	for _, size := range []int{0, 1, 127, 128, 255, 256, 65536} {
		var value asn1.RawValue
		contents := bytes.Repeat([]byte{7}, size)
		if rest, err := asn1.Unmarshal(withLength(4, contents), &value); err != nil || len(rest) != 0 || !bytes.Equal(value.Bytes, contents) {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
}

// Whatever is given back is either the data itself or a structure that Go can read.
func FuzzToDER(f *testing.F) {
	for _, name := range []string{"nss-ber.p12", "openssl-streamed.p7b", "java-plain.p12"} {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got := toDER(data)
		if bytes.Equal(got, data) {
			return
		}
		var value asn1.RawValue
		if rest, err := asn1.Unmarshal(got, &value); err != nil || len(rest) != 0 {
			t.Errorf("%x became %x: %v", data, got, err)
		}
	})
}
