package truststore

import (
	"crypto/sha1"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/clavesight/clavesight/internal/scan/host/certread"
)

// fakeRegistry holds registry values for tests: key -> value name -> data.
type fakeRegistry map[string]map[string][]byte

func (f fakeRegistry) SubKeys(key string) []string {
	names := []string{}
	for k := range f {
		if rest, found := strings.CutPrefix(k, key+`\`); found && !strings.Contains(rest, `\`) {
			names = append(names, rest)
		}
	}
	return names
}

func (f fakeRegistry) Binary(key, name string) ([]byte, bool) {
	value, found := f[key][name]
	return value, found
}

// add puts a certificate in a store, as Windows does: a key named by its
// SHA-1 thumbprint holding a Blob of properties.
func (f fakeRegistry) add(store string, der []byte, properties map[int][]byte) {
	sum := sha1.Sum(der)
	blob := []byte{}
	put := func(id int, data []byte) {
		header := make([]byte, 12)
		binary.LittleEndian.PutUint32(header[0:], uint32(id))
		binary.LittleEndian.PutUint32(header[4:], 1)
		binary.LittleEndian.PutUint32(header[8:], uint32(len(data)))
		blob = append(append(blob, header...), data...)
	}
	for id, data := range properties {
		put(id, data)
	}
	put(certread.PropCertificate, der)
	f[store+`\Certificates\`+strings.ToUpper(hex.EncodeToString(sum[:]))] = map[string][]byte{"Blob": blob}
}

// der builds a DER element.
func der(class, tag int, compound bool, parts ...[]byte) []byte {
	data, _ := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: compound, Bytes: concat(parts...)})
	return data
}

func concat(parts ...[]byte) []byte {
	all := []byte{}
	for _, part := range parts {
		all = append(all, part...)
	}
	return all
}

func sequence(parts ...[]byte) []byte  { return der(0, asn1.TagSequence, true, parts...) }
func explicit0(parts ...[]byte) []byte { return der(2, 0, true, parts...) }
func oid(ids ...int) []byte            { data, _ := asn1.Marshal(asn1.ObjectIdentifier(ids)); return data }

// makeCTL builds a certificate trust list shaped like Microsoft's,
// listing the given certificates by SHA-1 thumbprint (unsigned: it is
// not checked).
func makeCTL(certificates ...[]byte) []byte {
	subjects := [][]byte{}
	for _, certificate := range certificates {
		sum := sha1.Sum(certificate)
		attribute := sequence(oid(1, 3, 6, 1, 4, 1, 311, 10, 11, 20), der(0, asn1.TagSet, true, der(0, asn1.TagOctetString, false, sum[:])))
		subjects = append(subjects, sequence(der(0, asn1.TagOctetString, false, sum[:]), der(0, asn1.TagSet, true, attribute)))
	}
	sha1Algorithm := sequence(oid(1, 3, 14, 3, 2, 26), []byte{5, 0})
	ctl := sequence(
		sequence(oid(1, 3, 6, 1, 4, 1, 311, 10, 3, 9)), // subjectUsage
		der(0, asn1.TagInteger, false, []byte{1}),      // sequenceNumber
		der(0, asn1.TagUTCTime, false, []byte("261107040109Z")),
		sha1Algorithm,
		sequence(subjects...))
	signedData := sequence(der(0, asn1.TagInteger, false, []byte{1}), der(0, asn1.TagSet, true),
		sequence(oid(1, 3, 6, 1, 4, 1, 311, 10, 1), explicit0(ctl)))
	return sequence(oid(1, 2, 840, 113549, 1, 7, 2), explicit0(signedData))
}

// utf16Name encodes a friendly name as Windows stores it.
func utf16Name(name string) []byte {
	data := []byte{}
	for _, unit := range utf16.Encode([]rune(name + "\x00")) {
		data = binary.LittleEndian.AppendUint16(data, unit)
	}
	return data
}

// digiCertG2 is the real Blob of DigiCert Global Root G2 in AuthRoot on
// Windows Server 2025 (2026-12-07): a friendly name, the uses it is
// trusted for, and Microsoft's "not before" limit (properties 126, 127).
var digiCertG2 = "" +
	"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" +
	"XVZbotlmbrM1N+Uytg=="

func TestReadWindows(t *testing.T) {
	registry := fakeRegistry{}
	program, local, policy := newRoot(t, "Microsoft Listed Root"), newRoot(t, "Corporate Root"), newRoot(t, "Group Policy Root")
	registry.add(systemCertificates+`\ROOT`, program, map[int][]byte{certread.PropFriendlyName: utf16Name("Listed")})
	registry.add(systemCertificates+`\ROOT`, local, nil)
	registry.add(`SOFTWARE\Policies\Microsoft\SystemCertificates\Root`, policy, nil)
	g2, err := base64.StdEncoding.DecodeString(digiCertG2)
	if err != nil {
		t.Fatal(err)
	}
	registry[systemCertificates+`\AuthRoot\Certificates\DF3C24F9BFD666761B268073FE06D1CC8D4F82A4`] = map[string][]byte{"Blob": g2}
	registry.add(systemCertificates+`\Disallowed`, newRoot(t, "Bad 1"), nil)
	registry.add(systemCertificates+`\Disallowed`, newRoot(t, "Bad 2"), nil)
	registry[autoUpdateKey] = map[string][]byte{
		"EncodedCtl":               makeCTL(program, g2),
		"DisallowedCertEncodedCtl": makeCTL(newRoot(t, "x"), newRoot(t, "y"), newRoot(t, "z")),
	}

	result := ReadWindows(registry)
	if len(result.Problems) != 0 {
		t.Errorf("problems: %v", result.Problems)
	}
	got := []string{}
	for _, store := range result.Stores {
		for _, certificate := range store.Certificates {
			details := store.Windows[certread.Fingerprint(certificate)]
			got = append(got, store.Path+"|"+certificate.Subject.CommonName+"|"+details.Source+"|"+details.FriendlyName)
		}
	}
	for _, want := range []string{
		`HKLM\SOFTWARE\Microsoft\SystemCertificates\ROOT|Microsoft Listed Root|distribution|Listed`,
		`HKLM\SOFTWARE\Microsoft\SystemCertificates\ROOT|Corporate Root|added locally|`,
		`HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot|DigiCert Global Root G2|distribution|DigiCert Global Root G2`,
		`HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\Root|Group Policy Root|group policy|`,
	} {
		if !strings.Contains(strings.Join(got, "\n"), want) {
			t.Errorf("missing %s in\n%s", want, strings.Join(got, "\n"))
		}
	}
	if len(result.AddedLocally) != 1 {
		t.Errorf("added locally: %v", result.AddedLocally)
	}

	// The real Blob's uses and limit.
	authRoot := result.Stores[1]
	details := authRoot.Windows[certread.Fingerprint(authRoot.Certificates[0])]
	if strings.Join(details.TrustedFor, ",") != "client authentication,code signing,email protection,server authentication,time stamping" ||
		strings.Join(details.Limits, ",") != "not trusted for code signing in certificates issued after 2021-08-01" {
		t.Errorf("G2: %+v", details)
	}

	refused := []string{}
	for _, r := range result.Refused {
		refused = append(refused, r.Path+"="+string(rune('0'+r.Count)))
	}
	if strings.Join(refused, ",") != `HKLM\SOFTWARE\Microsoft\SystemCertificates\Disallowed=2,HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate\DisallowedCertEncodedCtl=3` {
		t.Errorf("refused: %v", refused)
	}
	if !strings.Contains(strings.Join(result.Notes, " "), "holds 2 roots") {
		t.Errorf("notes: %v", result.Notes)
	}
}

// Without Microsoft's list, no root in ROOT can be called "added locally".
func TestReadWindowsWithoutList(t *testing.T) {
	registry := fakeRegistry{}
	registry.add(systemCertificates+`\ROOT`, newRoot(t, "Some Root"), nil)
	result := ReadWindows(registry)
	if len(result.AddedLocally) != 0 || len(result.Stores) != 1 || !strings.Contains(strings.Join(result.Notes, " "), "could not be read") {
		t.Errorf("got %+v", result)
	}
}

func TestBlobLimits(t *testing.T) {
	// 2020-02-02 as a FILETIME, and a disallowed-use list of one unknown use.
	filetime := binary.LittleEndian.AppendUint64(nil, uint64(1580601600+11_644_473_600)*10_000_000)
	uses, _ := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 94, 1, 2}})
	limits := describeLimits(map[int][]byte{propDisallowedTime: filetime, propDisallowedUsage: uses, propNotBeforeTime: filetime})
	if strings.Join(limits, "|") != "not trusted for Microsoft use 1.3.6.1.4.1.311.94.1.2 since 2020-02-02|not trusted for any use in certificates issued after 2020-02-02" {
		t.Errorf("limits: %v", limits)
	}
	// A damaged Blob gives what could be read, without failing.
	if properties := certread.BlobProperties([]byte{32, 0, 0, 0, 1, 0, 0, 0, 0xff, 0, 0, 0, 1}); len(properties) != 0 {
		t.Errorf("damaged blob: %v", properties)
	}
}
