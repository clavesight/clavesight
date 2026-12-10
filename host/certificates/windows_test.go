package certificates

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"
	"time"
)

// fakeRegistry holds Blob values by key.
type fakeRegistry map[string][]byte

func (r fakeRegistry) SubKeys(key string) []string {
	names := []string{}
	prefix := key + `\`
	for k := range r {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix {
			names = append(names, k[len(prefix):])
		}
	}
	return names
}

func (r fakeRegistry) Binary(key, name string) ([]byte, bool) {
	value, found := r[key]
	return value, found && name == "Blob"
}

// property is one entry of a Blob: ID, 1, length, data.
func property(id uint32, data []byte) []byte {
	out := binary.LittleEndian.AppendUint32(nil, id)
	out = binary.LittleEndian.AppendUint32(out, 1)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(data)))
	return append(out, data...)
}

// The key provider properties of two real certificates, captured on
// Windows 11 26H2: a CNG key in the software key store, and a CryptoAPI key
// in the "Enhanced" provider.
const (
	softwareProvider = "1c0000006c0000000000000020000000000000000000000000000000740065002d00620031006300360064006100330065002d0038006400610031002d0034006500330061002d0039003500610065002d0038003600310065003300630064006300320033006500330000004d006900630072006f0073006f0066007400200053006f0066007400770061007200650020004b00650079002000530074006f0072006100670065002000500072006f00760069006400650072000000"
	enhancedProvider = "1c000000ac0000000100000020000000000000000000000001000000350062003100660038003800630037003500370062003900630064006100640061003700640039003600350034003800370032003900390031003300310031005f00370036006200380062006600650037002d0039003200350063002d0034003200660066002d0038006600370065002d003000370030006300350030006200380035003300660033000000000000004d006900630072006f0073006f0066007400200045006e00680061006e006300650064002000430072007900700074006f0067007200610070006800690063002000500072006f00760069006400650072002000760031002e00300000000000"
)

func TestKeyLocation(t *testing.T) {
	software, _ := hex.DecodeString(softwareProvider)
	enhanced, _ := hex.DecodeString(enhancedProvider)
	if where, provider := keyLocation(software); where != KeySoftware || provider != "Microsoft Software Key Storage Provider" {
		t.Errorf("%q %q", where, provider)
	}
	if where, provider := keyLocation(enhanced); where != KeySoftware || provider != "Microsoft Enhanced Cryptographic Provider v1.0" {
		t.Errorf("%q %q", where, provider)
	}
	if where, _ := keyLocation(nil); where != KeyNone {
		t.Errorf("no property should mean no key here, got %q", where)
	}
	// The TPM, a smart card and an unknown provider, built from the real
	// layout with another provider name.
	named := func(name string) []byte {
		data := make([]byte, 28)
		binary.LittleEndian.PutUint32(data[0:], 28)
		binary.LittleEndian.PutUint32(data[4:], 28)
		for _, unit := range name {
			data = binary.LittleEndian.AppendUint16(data, uint16(unit))
		}
		return append(data, 0, 0)
	}
	for name, want := range map[string]string{
		"Microsoft Platform Crypto Provider":        KeyTPM,
		"Microsoft Smart Card Key Storage Provider": KeySmart,
		"Vendor HSM Provider":                       KeyOther,
	} {
		if where, provider := keyLocation(named(name)); where != want || provider != name {
			t.Errorf("%s: %q %q", name, where, provider)
		}
	}
	// A pointer outside the data is not followed.
	bad := make([]byte, 28)
	binary.LittleEndian.PutUint32(bad[4:], 5000)
	if _, provider := keyLocation(bad); provider != "" {
		t.Errorf("provider %q", provider)
	}
}

func TestRead(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "web.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	software, _ := hex.DecodeString(softwareProvider)
	base := systemCertificates + `\MY\Certificates\`
	r := fakeRegistry{
		base + "AAAA": append(property(2, software), property(32, der)...), // with a key
		base + "BBBB": property(32, der),                                   // certificate only
		base + "CCCC": property(32, []byte("not a certificate")),
		base + "DDDD": property(11, []byte{}),
		systemCertificates + `\WebHosting\Certificates\EEEE`: property(32, der),
	}
	result := Read(r, "HKLM", "machine")
	if len(result.Certificates) != 3 || len(result.Problems) != 2 {
		t.Fatalf("%d certificates, problems %v", len(result.Certificates), result.Problems)
	}
	keys := map[string]int{}
	for _, c := range result.Certificates {
		keys[c.Key]++
		if c.Certificate.Subject.CommonName != "web.example.test" || c.Owner != "machine" || c.Thumbprint == "" {
			t.Errorf("%+v", c)
		}
	}
	if keys[KeySoftware] != 1 || keys[KeyNone] != 2 {
		t.Errorf("keys: %v", keys)
	}
}
