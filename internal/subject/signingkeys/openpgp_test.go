package signingkeys

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

// many-kinds.gpg was made with gpg 2.4.7 on 2026-12-23. What is wanted here is
// what "gpg --list-keys --with-colons" says of the same keys, but for the
// encryption subkey, which is left out. Among them:
//
//	Classic: a primary key that only certifies, whose expiry was changed from
//	  two years to five, a signing subkey changed from one year to three, and
//	  an Ed25519 signing subkey;
//	Never/Second name: an expiry taken away, and the first name withdrawn;
//	Curve: also signed by another key, which changes nothing;
//	Gone and Subgone: a revoked key, and a revoked subkey.
func TestManyKinds(t *testing.T) {
	keys, err := ReadKeyring(readTestFile(t, "many-kinds.gpg"))
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, k := range keys {
		name, _, _ := strings.Cut(k.UserID, " <")
		line := fmt.Sprintf("%s %s %d %s", k.KeyID, k.Algorithm, k.Bits, k.Curve)
		for _, word := range []struct {
			is   bool
			text string
		}{{k.Subkey, "subkey"}, {k.CanSign, "signs"}, {k.Revoked, "revoked"}} {
			if word.is {
				line += " " + word.text
			}
		}
		if !k.Expires.IsZero() {
			line += " until " + k.Expires.Format("2006-01-02")
		}
		got = append(got, line+" | "+name)
	}
	want := `5CCC0C4C50997709 RSA 2048  until 2031-12-22 | Classic
5EC1B766D1096ED6 RSA 2048  subkey signs until 2029-12-22 | Classic
AFBBAFE3BAB24273 Ed25519 256  subkey signs | Classic
FEE1C8EACF508BC3 Ed25519 256  signs | Second name
2F9C22C31049DD1A ECDSA 384 P-384 signs | Curve
062928A12677B7F7 ECDSA 256 brainpoolP256r1 signs | Brain
F4863DAC5F74BFE5 DSA 2048  signs | Dsa
BFF7B1B2FAF135E8 ECDSA 256 secp256k1 signs | Koblitz
DFC106233DC8D75B RSA 2048  signs revoked | Gone
F93BB35A213E808A RSA 2048  signs | Subgone
CA729183B24CC3D1 RSA 2048  subkey signs revoked | Subgone
FF6C60FD465B7D51 RSA 2048  signs | Signer`
	if strings.Join(got, "\n") != want {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), want)
	}
}

// A keyring cut short anywhere gives the keys before the cut, and an error
// unless the cut falls between two packets. A key is never lost because a
// subkey after it cannot be read.
func TestKeyringCutShort(t *testing.T) {
	data := readTestFile(t, "many-kinds.gpg")
	// Where each packet ends, and how many primary keys there are by then.
	ends, primaries := map[int]bool{0: true}, make([]int, len(data)+1)
	count := 0
	for rest := data; len(rest) > 0; {
		tag, _, next, err := nextPacket(rest)
		if err != nil {
			t.Fatal(err)
		}
		if tag == tagPublicKey {
			count++
		}
		end := len(data) - len(next)
		ends[end] = true
		primaries[end] = count
		rest = next
	}
	for length := 1; length < len(data); length++ {
		if primaries[length] == 0 {
			primaries[length] = primaries[length-1]
		}
		keys, err := ReadKeyring(data[:length])
		found := 0
		for _, k := range keys {
			if !k.Subkey {
				found++
			}
		}
		if (err == nil) != ends[length] || found != primaries[length] {
			t.Fatalf("cut to %d bytes: %d primary keys, want %d; error %v", length, found, primaries[length], err)
		}
	}
	// A subkey of a version that does not exist.
	key := append(v6Key(tagPublicKey, 27, 32), newPacket(tagSubkey, []byte{9, 0, 0, 0, 0, 1, 0, 0})...)
	if keys, err := ReadKeyring(key); err == nil || len(keys) != 1 {
		t.Errorf("a subkey of an unknown version: %d keys, %v", len(keys), err)
	}
}

// v4Key writes a version 4 key packet, created on 1 January 2025.
func v4Key(tag, algorithm int, material []byte) []byte {
	body := binary.BigEndian.AppendUint32([]byte{4}, uint32(keyMade.Unix()))
	return newPacket(tag, append(append(body, byte(algorithm)), material...))
}

var keyMade = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

// subpacket writes one subpacket of a signature, with a length of one, two or
// five bytes.
func subpacket(kind byte, data []byte, lengthBytes int) []byte {
	n := len(data) + 1
	header := []byte{byte(n)}
	switch lengthBytes {
	case 2: // only for 192 bytes and more
		header = []byte{byte((n-192)>>8) + 192, byte(n - 192)}
	case 5:
		header = binary.BigEndian.AppendUint32([]byte{255}, uint32(n))
	}
	return append(append(header, kind), data...)
}

// sig describes a signature to write: when it was made (days after the key),
// the key's lifetime in days it states (0: none), its flags (-1: none), and
// who made it (an ID or fingerprint; nil: not said).
type sig struct {
	kind, day, life, flags int
	issuer                 []byte
	version                byte // 4 if 0
	long                   bool // write its subpackets' lengths in five bytes
}

func (s sig) packet() []byte {
	size := 1
	if s.long {
		size = 5
	}
	number := func(days int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(days*24*60*60)) }
	hashed := subpacket(2, binary.BigEndian.AppendUint32(nil, uint32(keyMade.AddDate(0, 0, s.day).Unix())), size)
	if s.life > 0 {
		hashed = append(hashed, subpacket(9, number(s.life), size)...)
	}
	if s.flags >= 0 {
		hashed = append(hashed, subpacket(27, []byte{byte(s.flags)}, size)...)
	}
	// The unhashed area may be changed by anyone: a lifetime, flags and a time
	// there mean nothing. The first is a "notation" of 300 bytes, passed over.
	unhashed := subpacket(20, make([]byte, 300), 2)
	unhashed = append(unhashed, subpacket(9, number(1), 1)...)
	unhashed = append(unhashed, subpacket(27, []byte{0x04}, 1)...)
	unhashed = append(unhashed, subpacket(2, []byte{255, 0, 0, 0}, 1)...)
	switch len(s.issuer) {
	case 8:
		unhashed = append(unhashed, subpacket(16, s.issuer, 1)...)
	case 20:
		unhashed = append(unhashed, subpacket(33, append([]byte{4}, s.issuer...), 1)...)
	}
	version, area := s.version, func(b []byte) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...) }
	switch version {
	case 0:
		version = 4
	case 6:
		area = func(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) }
	}
	body := append([]byte{version, byte(s.kind), 27, 8}, area(hashed)...)
	return newPacket(tagSignature, append(body, area(unhashed)...))
}

// The rules of which signature counts, with signatures gpg does not write in
// this order. Each is for an Ed25519 key with one name.
func TestWhichSignatureCounts(t *testing.T) {
	primary := v4Key(tagPublicKey, 27, make([]byte, 32))
	alone, err := ReadKeyring(primary)
	if err != nil || len(alone) != 1 {
		t.Fatal(alone, err)
	}
	fingerprint, _ := hex.DecodeString(alone[0].Fingerprint)
	id, other := fingerprint[12:], []byte("somebody")
	stranger := []byte("somebody else's key.")
	name := newPacket(tagUserID, []byte("Name"))
	const certify, sign = 0x01, 0x02

	for _, test := range []struct {
		what    string
		before  []sig // on the key itself, before its name
		after   []sig // after the name
		expires int   // days after the key was made; 0: never
		signs   bool
		revoked bool
	}{
		{what: "no signature: judged by the algorithm", signs: true},
		{what: "a lifetime", after: []sig{{kind: 0x13, day: 0, life: 100, flags: sign, issuer: id}}, expires: 100, signs: true},
		{what: "the issuer by fingerprint", after: []sig{{kind: 0x13, life: 100, flags: certify, issuer: fingerprint}}, expires: 100},
		{what: "no issuer: taken for its own", after: []sig{{kind: 0x10, life: 100, flags: certify}}, expires: 100},
		{what: "long subpacket lengths", after: []sig{{kind: 0x13, life: 100, flags: certify, issuer: id, long: true}}, expires: 100},
		{what: "a version 6 signature", after: []sig{{kind: 0x13, life: 100, flags: certify, issuer: id, version: 6}}, expires: 100},
		{what: "the newer comes first", after: []sig{{kind: 0x13, day: 9, life: 200, flags: sign, issuer: id}, {kind: 0x13, day: 1, life: 100, flags: certify, issuer: id}},
			expires: 200, signs: true},
		{what: "the newer takes the lifetime away", after: []sig{{kind: 0x13, day: 1, life: 100, flags: sign, issuer: id}, {kind: 0x13, day: 9, flags: sign, issuer: id}}, signs: true},
		{what: "the newer has no flags", after: []sig{{kind: 0x13, day: 1, flags: certify, issuer: id}, {kind: 0x13, day: 9, life: 50, flags: -1, issuer: id}}, expires: 50},
		{what: "someone else's, by ID and by fingerprint", after: []sig{{kind: 0x13, day: 1, life: 100, flags: sign, issuer: id},
			{kind: 0x13, day: 9, life: 5, flags: certify, issuer: other}, {kind: 0x13, day: 9, life: 5, flags: certify, issuer: stranger}}, expires: 100, signs: true},
		{what: "someone else's revocation", before: []sig{{kind: 0x20, flags: -1, issuer: other}}, signs: true},
		{what: "its own revocation", before: []sig{{kind: 0x20, flags: -1, issuer: id}}, signs: true, revoked: true},
		{what: "a direct signature adds a lifetime", before: []sig{{kind: 0x1f, day: 1, life: 70, flags: certify, issuer: id}}, expires: 70},
		{what: "a later direct signature clears nothing", after: []sig{{kind: 0x13, day: 1, life: 100, flags: certify, issuer: id}, {kind: 0x1f, day: 9, flags: -1, issuer: id}}, expires: 100},
		{what: "a subkey's kinds of signature mean nothing here", after: []sig{{kind: 0x18, life: 3, flags: certify, issuer: id}, {kind: 0x28, flags: -1, issuer: id}}, signs: true},
		{what: "a version that does not exist", after: []sig{{kind: 0x13, life: 3, flags: certify, issuer: id, version: 9}}, signs: true},
	} {
		data := append([]byte{}, primary...)
		for _, s := range test.before {
			data = append(data, s.packet()...)
		}
		data = append(data, name...)
		for _, s := range test.after {
			data = append(data, s.packet()...)
		}
		keys, err := ReadKeyring(data)
		if err != nil || len(keys) != 1 {
			t.Fatalf("%s: %+v, %v", test.what, keys, err)
		}
		want := time.Time{}
		if test.expires > 0 {
			want = keyMade.AddDate(0, 0, test.expires)
		}
		if k := keys[0]; !k.Expires.Equal(want) || k.CanSign != test.signs || k.Revoked != test.revoked || k.UserID != "Name" || !k.Created.Equal(keyMade) {
			t.Errorf("%s: expires %v (want %v), signs %v, revoked %v, name %q", test.what, k.Expires, want, k.CanSign, k.Revoked, k.UserID)
		}
	}

	// A subkey's own signatures are about it, and not about its primary key.
	data := append(append([]byte{}, primary...), name...)
	data = append(data, v4Key(tagSubkey, 1, []byte{0x08, 0x00, 0x80})...)
	data = append(data, sig{kind: 0x18, life: 30, flags: sign, issuer: id}.packet()...)
	data = append(data, sig{kind: 0x28, flags: -1, issuer: id}.packet()...)
	data = append(data, sig{kind: 0x20, flags: -1, issuer: id}.packet()...) // a primary key's kind: not for a subkey
	keys, err := ReadKeyring(data)
	if err != nil || len(keys) != 2 || keys[0].Revoked || !keys[0].Expires.IsZero() ||
		!keys[1].Revoked || !keys[1].Expires.Equal(keyMade.AddDate(0, 0, 30)) || keys[1].Bits != 2048 {
		t.Errorf("a subkey: %+v, %v", keys, err)
	}
}

// Names: the first not withdrawn, by the key's owner only.
func TestWithdrawnNames(t *testing.T) {
	primary := v4Key(tagPublicKey, 27, make([]byte, 32))
	alone, _ := ReadKeyring(primary)
	fingerprint, _ := hex.DecodeString(alone[0].Fingerprint)
	own := sig{kind: 0x13, flags: 2, issuer: fingerprint}.packet()
	withdrawn := sig{kind: 0x30, flags: -1, issuer: fingerprint}.packet()
	others := sig{kind: 0x30, flags: -1, issuer: []byte("somebody")}.packet()
	name := func(text string) []byte { return newPacket(tagUserID, []byte(text)) }
	for want, parts := range map[string][][]byte{
		"First":        {name("First"), own, name("Second"), own},
		"Second":       {name("First"), own, withdrawn, name("Second"), own, name("Third"), own},
		"Third":        {name("First"), withdrawn, name("Second"), withdrawn, name("Third"), own},
		"Kept":         {name("Kept"), own, name("Second"), own, withdrawn, name("Third"), own},
		"Not by you":   {name("Not by you"), own, others, name("Second"), own},
		"Only":         {name("Only"), own, withdrawn},
		"Not UTF-8: ?": {name("Not UTF-8: \xff"), own},
	} {
		data := append([]byte{}, primary...)
		for _, part := range parts {
			data = append(data, part...)
		}
		if keys, err := ReadKeyring(data); err != nil || len(keys) != 1 || keys[0].UserID != want {
			t.Errorf("want %q: %+v, %v", want, keys, err)
		}
	}
}

// Armour as different programs write it.
func TestArmour(t *testing.T) {
	text := base64.StdEncoding.EncodeToString(v4Key(tagPublicKey, 27, make([]byte, 32)))
	const begin, end = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n", "-----END PGP PUBLIC KEY BLOCK-----\n"
	usual := begin + "\n" + text[:20] + "\n" + text[20:] + "\n=abcd\n" + end
	for what, test := range map[string]struct {
		armour string
		keys   int
	}{
		"usual":             {usual, 1},
		"headers":           {begin + "Version: GnuPG v2\nComment: a\n\n" + text + "\n" + end, 1},
		"no blank line":     {begin + text + "\n" + end, 1},
		"Windows line ends": {strings.ReplaceAll(usual, "\n", "\r\n"), 1},
		"text around two":   {"hello\n" + usual + "between\n" + usual + "after\n", 2},
		"indented":          {strings.ReplaceAll(usual, "\n", "\n  "), 1},
	} {
		if keys, err := ReadKeyring([]byte(test.armour)); err != nil || len(keys) != test.keys {
			t.Errorf("%s: %d keys, %v", what, len(keys), err)
		}
	}
	for what, armour := range map[string]string{"no end": begin + "\n" + text + "\n", "not base64": begin + "\n!!!!\n" + end} {
		if keys, err := ReadKeyring([]byte(armour)); err == nil {
			t.Errorf("%s: read as %+v", what, keys)
		}
	}
}

// Algorithms and curves that are rare or not known are named by number.
func TestRareAlgorithms(t *testing.T) {
	curve := func(oid ...byte) []byte { return append([]byte{byte(len(oid))}, oid...) }
	for _, test := range []struct {
		algorithm int
		material  []byte
		want      string
	}{
		{27, make([]byte, 32), "Ed25519 256 "},
		{28, make([]byte, 57), "Ed448 448 "},
		{22, curve(0x2b, 0x65, 0x71), "Ed448 448 "},
		{19, curve(0x2b, 0x81, 0x04, 0, 0x23), "ECDSA 521 P-521"},
		{19, curve(0x2a, 1), "ECDSA 0 curve 2a01"},
		{19, []byte{9, 1}, "ECDSA 0 "},
		{17, []byte{0x04, 0x00, 0x80}, "DSA 1024 "},
		{99, nil, "OpenPGP algorithm 99 0 "},
	} {
		keys, err := ReadKeyring(v4Key(tagPublicKey, test.algorithm, test.material))
		if err != nil || len(keys) != 1 {
			t.Fatalf("algorithm %d: %v", test.algorithm, err)
		}
		if got := fmt.Sprintf("%s %d %s", keys[0].Algorithm, keys[0].Bits, keys[0].Curve); got != test.want {
			t.Errorf("algorithm %d: %q, want %q", test.algorithm, got, test.want)
		}
	}
	// A version 3 key: a validity in days comes before the algorithm, and it is
	// given no fingerprint.
	old := newPacket(tagPublicKey, []byte{3, 0x30, 0, 0, 0, 0, 0, 1, 0x04, 0x00, 0x80})
	if keys, err := ReadKeyring(old); err != nil || len(keys) != 1 || keys[0].Algorithm != "RSA" || keys[0].Bits != 1024 || keys[0].Fingerprint != "" {
		t.Errorf("version 3: %+v, %v", keys, err)
	}
}

// ed448.gpg is an Ed448 key with an X448 subkey, which gpg 2.4.7 writes in its
// own version 5 form ("--compliance=gnupg"). The fingerprint is gpg's.
func TestVersion5Key(t *testing.T) {
	keys, err := ReadKeyring(readTestFile(t, "ed448.gpg"))
	if err != nil || len(keys) != 1 {
		t.Fatalf("%+v, %v", keys, err)
	}
	if k := keys[0]; k.Algorithm != "Ed448" || k.Bits != 448 || k.Version != 5 || !k.CanSign || k.UserID != "Goldilocks <ed448@example.com>" ||
		k.Fingerprint != "BEE253233624CB7B19655E2E896DC6088966DB0E51D7F28E8E2A56D9952C85C0" || k.KeyID != "BEE253233624CB7B" {
		t.Errorf("%+v", k)
	}
}
