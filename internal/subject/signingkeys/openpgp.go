// Package signingkeys finds the keys a machine trusts to sign the
// software it installs or starts, and says what kind of key each is:
//
//   - package-signing keys: apt's keyrings (apt.go), rpm's imported keys
//     and the keys its repositories name (rpm.go), FreeBSD pkg's trusted
//     fingerprints (pkg.go);
//   - Secure Boot's keys: the firmware's lists of trusted certificates and
//     keys (PK, KEK, db), the refused list (dbx), and shim's Machine Owner
//     Keys on Linux (secureboot*.go, efi.go);
//   - the Linux kernel's keys for modules and file signatures, and
//     whether module signatures are required (kernel*.go).
//
// Whoever has the private part of one of these keys can make the machine
// install or boot software of their choosing, and the keys live for years:
// they are the long-lived keys a quantum computer would be turned on first.
//
// Package-signing keys are OpenPGP public keys, read here (openpgp.go) by
// a small reader of our own rather than a library: only the public key
// packets and a few facts from their signatures are needed (algorithm,
// size or curve, fingerprint, name, expiry, revocation), and it also
// knows the post-quantum OpenPGP algorithms. Nothing is verified: these
// files are what the machine already trusts, and the question is only
// what kind of keys they are.
package signingkeys

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// OpenPGPKey is one key from an OpenPGP keyring: a primary key or one of
// its subkeys.
type OpenPGPKey struct {
	// Algorithm is "RSA", "DSA", "ECDSA" (with Curve), "Ed25519",
	// "Ed448", "ML-DSA-65+Ed25519", "SLH-DSA-SHAKE-128s" and so on, or
	// "OpenPGP algorithm N" for a number not known here.
	Algorithm string
	Bits      int
	Curve     string

	Version     int    // the key packet's version: 4, or 6 for the newer format (RFC 9580)
	Fingerprint string // upper-case hexadecimal, as gpg shows it
	KeyID       string // the 16-digit short form

	// UserID is the primary key's name ("Debian Archive Automatic
	// Signing Key (13/trixie) <ftpmaster@debian.org>"); for a subkey it is
	// its primary key's name.
	UserID string
	// Subkey is true for a subkey; Primary is then its primary key's
	// fingerprint.
	Subkey  bool
	Primary string

	Created time.Time
	Expires time.Time // zero: it does not expire
	Revoked bool

	// CanSign says whether the key may sign data (packages, release
	// files): from its key flags, or, where none are given, from its
	// algorithm. A primary key is shown whether it signs or not, as it
	// vouches for its subkeys; a subkey that cannot sign (an encryption
	// subkey) is of no interest here and is left out of Keys.
	CanSign bool
}

// The OpenPGP packet types used here (RFC 9580, section 5).
const (
	tagSignature = 2
	tagPublicKey = 6
	tagUserID    = 13
	tagSubkey    = 14
)

// Signature types used here.
const (
	sigCertificationFirst = 0x10 // 0x10 to 0x13: a certification of a user ID
	sigCertificationLast  = 0x13
	sigSubkeyBinding      = 0x18
	sigDirectKey          = 0x1f
	sigKeyRevocation      = 0x20
	sigSubkeyRevocation   = 0x28

	sigCertificationRevocation = 0x30 // withdraws a certification: from the key itself, that user ID
)

// ErrKeybox is returned for a GnuPG "keybox" file (pubring.kbx), a
// different format that apt does not accept either.
var ErrKeybox = errors.New("a GnuPG keybox file, not an OpenPGP keyring")

// ReadKeyring reads every key in an OpenPGP keyring: binary (a .gpg or
// .pgp file) or ASCII-armoured (.asc, "-----BEGIN PGP PUBLIC KEY
// BLOCK-----"), with one or several keys. Subkeys that cannot sign are
// left out.
func ReadKeyring(data []byte) ([]OpenPGPKey, error) {
	if len(data) >= 12 && string(data[8:12]) == "KBXf" {
		return nil, ErrKeybox
	}
	if bytes.Contains(data, []byte("-----BEGIN PGP")) {
		blocks, err := dearmor(data)
		if err != nil {
			return nil, err
		}
		keys := []OpenPGPKey{}
		for _, block := range blocks {
			found, err := readPackets(block)
			if err != nil {
				return keys, err
			}
			keys = append(keys, found...)
		}
		return keys, nil
	}
	return readPackets(data)
}

// dearmor turns ASCII armour back into binary: the base64 text between
// each "-----BEGIN PGP ..." line and its "-----END" line, after the
// armour headers ("Comment: ...") and the blank line that ends them, and
// before the "=XXXX" checksum line. Each block is returned on its own.
func dearmor(data []byte) ([][]byte, error) {
	blocks := [][]byte{}
	inBlock, inHeaders := false, false
	text := strings.Builder{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "-----BEGIN PGP"):
			inBlock, inHeaders = true, true
			text.Reset()
		case !inBlock:
			// text outside a block is ignored
		case strings.HasPrefix(line, "-----END PGP"):
			decoded, err := base64.StdEncoding.DecodeString(text.String())
			if err != nil {
				return blocks, fmt.Errorf("armoured key: %v", err)
			}
			blocks = append(blocks, decoded)
			inBlock = false
		case inHeaders:
			// Headers are "Name: value" lines, ended by a blank line.
			// Some writers leave out the blank line, so a line that is
			// not a header starts the base64 text.
			if line == "" {
				inHeaders = false
			} else if !strings.Contains(line, ": ") {
				inHeaders = false
				text.WriteString(line)
			}
		case strings.HasPrefix(line, "="):
			// the checksum: not needed, the packets are checked as read
		default:
			text.WriteString(line)
		}
	}
	if len(blocks) == 0 {
		return nil, errors.New("no complete armoured block")
	}
	return blocks, nil
}

// readPackets reads a sequence of OpenPGP packets: each primary key is
// followed by its user IDs, subkeys and the signatures on them.
func readPackets(data []byte) ([]OpenPGPKey, error) {
	keys := []OpenPGPKey{}
	var primary *keyState // the primary key being read
	var current *keyState // the key the next signatures are about (primary or subkey)
	finish := func() {
		if primary == nil {
			return
		}
		keys = append(keys, primary.key)
		for _, sub := range primary.subkeys {
			sub.key.UserID = primary.key.UserID
			if sub.key.CanSign {
				keys = append(keys, sub.key)
			}
		}
		primary, current = nil, nil
	}

	for len(data) > 0 {
		tag, body, rest, err := nextPacket(data)
		if err != nil {
			finish()
			return keys, err
		}
		data = rest
		switch tag {
		case tagPublicKey:
			finish()
			key, err := readKeyPacket(body, tagPublicKey)
			if err != nil {
				return keys, err
			}
			primary = &keyState{key: key}
			current = primary
		case tagSubkey:
			if primary == nil {
				continue
			}
			key, err := readKeyPacket(body, tagSubkey)
			if err != nil {
				finish() // the primary key before it was read
				return keys, err
			}
			key.Subkey, key.Primary = true, primary.key.Fingerprint
			sub := &keyState{key: key}
			primary.subkeys = append(primary.subkeys, sub)
			current = sub
		case tagUserID:
			if primary == nil {
				continue
			}
			// The key goes by its first name that has not been withdrawn.
			if primary.key.UserID == "" || primary.nameRevoked {
				primary.key.UserID = strings.ToValidUTF8(string(body), "?")
				primary.nameRevoked, primary.nameCurrent = false, true
			} else {
				primary.nameCurrent = false
			}
			current = primary // signatures after a user ID are about the primary key
		case tagSignature:
			if primary != nil {
				primary.applySignature(current, body)
			}
		}
		// Other packets (trust packets, user attributes such as photos)
		// are passed over.
	}
	finish()
	return keys, nil
}

// keyState is a key being read, with what its newest self-signature
// said so far.
type keyState struct {
	key        OpenPGPKey
	subkeys    []*keyState
	newestSelf time.Time // the creation time of the self-signature used

	// For a primary key: whether the user ID last read is the one the key
	// goes by, and whether that one was withdrawn (its owner's revocation
	// follows it).
	nameCurrent, nameRevoked bool
}

// nextPacket splits off the first packet: its type, its body and what
// follows it. Both header formats are read: the old one (still written
// by gpg for keys) and the new one.
func nextPacket(data []byte) (tag int, body, rest []byte, err error) {
	if data[0]&0x80 == 0 {
		return 0, nil, nil, errors.New("not an OpenPGP packet")
	}
	length, headerLength := 0, 0
	if data[0]&0x40 != 0 { // new format
		tag = int(data[0] & 0x3f)
		if len(data) < 2 {
			return 0, nil, nil, errors.New("packet cut short")
		}
		switch first := int(data[1]); {
		case first < 192:
			length, headerLength = first, 2
		case first < 224:
			if len(data) < 3 {
				return 0, nil, nil, errors.New("packet cut short")
			}
			length, headerLength = (first-192)<<8+int(data[2])+192, 3
		case first == 255:
			if len(data) < 6 {
				return 0, nil, nil, errors.New("packet cut short")
			}
			length, headerLength = int(binary.BigEndian.Uint32(data[2:6])), 6
		default:
			// "Partial" lengths are for messages, never for keys.
			return 0, nil, nil, errors.New("partial packet lengths are not used in keys")
		}
	} else { // old format
		tag = int(data[0]>>2) & 0x0f
		switch data[0] & 0x03 {
		case 0:
			headerLength = 2
		case 1:
			headerLength = 3
		case 2:
			headerLength = 5
		case 3: // to the end of the data
			return tag, data[1:], nil, nil
		}
		if len(data) < headerLength {
			return 0, nil, nil, errors.New("packet cut short")
		}
		for _, b := range data[1:headerLength] {
			length = length<<8 + int(b)
		}
	}
	if length < 0 || len(data) < headerLength+length {
		return 0, nil, nil, errors.New("packet cut short")
	}
	return tag, data[headerLength : headerLength+length], data[headerLength+length:], nil
}

// readKeyPacket reads a public key or public subkey packet (RFC 9580,
// section 5.5.2): its version, creation time, algorithm and the start of
// its key material, which gives the size or curve.
func readKeyPacket(body []byte, tag int) (OpenPGPKey, error) {
	key := OpenPGPKey{}
	if len(body) < 6 {
		return key, errors.New("key packet cut short")
	}
	key.Version = int(body[0])
	key.Created = time.Unix(int64(binary.BigEndian.Uint32(body[1:5])), 0).UTC()
	var algorithmID int
	var material []byte
	switch key.Version {
	case 3: // very old RSA keys: a validity period in days comes first
		if len(body) < 8 {
			return key, errors.New("key packet cut short")
		}
		algorithmID, material = int(body[7]), body[8:]
	case 4:
		algorithmID, material = int(body[5]), body[6:]
	case 5, 6: // the key material's length comes first
		if len(body) < 10 {
			return key, errors.New("key packet cut short")
		}
		algorithmID, material = int(body[5]), body[10:]
	default:
		return key, fmt.Errorf("key packet version %d is not known", key.Version)
	}
	describeKey(&key, algorithmID, material)

	// The fingerprint is a hash of the whole packet body with a short
	// header (RFC 9580, section 5.5.4). Version 3 keys used another
	// scheme (MD5 of the RSA numbers) and are given none.
	switch key.Version {
	case 4:
		sum := sha1.Sum(append([]byte{0x99, byte(len(body) >> 8), byte(len(body))}, body...))
		key.Fingerprint = strings.ToUpper(hex.EncodeToString(sum[:]))
		key.KeyID = key.Fingerprint[len(key.Fingerprint)-16:]
	case 5, 6:
		prefix := byte(0x9b)
		if key.Version == 5 {
			prefix = 0x9a
		}
		length := make([]byte, 4)
		binary.BigEndian.PutUint32(length, uint32(len(body)))
		sum := sha256.Sum256(append(append([]byte{prefix}, length...), body...))
		key.Fingerprint = strings.ToUpper(hex.EncodeToString(sum[:]))
		key.KeyID = key.Fingerprint[:16]
	}
	return key, nil
}

// algorithms are the OpenPGP public key algorithm numbers (RFC 9580,
// section 9.1, and for 30 to 36 the post-quantum draft,
// draft-ietf-openpgp-pqc). signs says whether the algorithm can sign.
var algorithms = map[int]struct {
	name  string
	signs bool
}{
	1:  {"RSA", true},
	2:  {"RSA", false}, // RSA encrypt-only (deprecated)
	3:  {"RSA", true},  // RSA sign-only (deprecated)
	16: {"Elgamal", false},
	17: {"DSA", true},
	18: {"ECDH", false},
	19: {"ECDSA", true},
	20: {"Elgamal", false}, // the old sign-and-encrypt form, never used now
	22: {"EdDSA", true},    // EdDSALegacy: Ed25519 written the older way
	25: {"X25519", false},
	26: {"X448", false},
	27: {"Ed25519", true},
	28: {"Ed448", true},
	30: {"ML-DSA-65+Ed25519", true},
	31: {"ML-DSA-87+Ed448", true},
	32: {"SLH-DSA-SHAKE-128s", true},
	33: {"SLH-DSA-SHAKE-128f", true},
	34: {"SLH-DSA-SHAKE-256s", true},
	35: {"ML-KEM-768+X25519", false},
	36: {"ML-KEM-1024+X448", false},
}

// curveOIDs are the curves OpenPGP names by object identifier, written
// as the identifier's bytes in hexadecimal, as they appear in a key.
var curveOIDs = map[string]struct {
	name string
	bits int
}{
	"2a8648ce3d030107":     {"P-256", 256},
	"2b81040022":           {"P-384", 384},
	"2b81040023":           {"P-521", 521},
	"2b8104000a":           {"secp256k1", 256},
	"2b2403030208010107":   {"brainpoolP256r1", 256},
	"2b240303020801010b":   {"brainpoolP384r1", 384},
	"2b240303020801010d":   {"brainpoolP512r1", 512},
	"2b06010401da470f01":   {"Ed25519", 256}, // for EdDSALegacy
	"2b060104019755010501": {"Curve25519", 256},
	"2b656e":               {"X25519", 256},
	"2b656f":               {"X448", 448},
	"2b6571":               {"Ed448", 448}, // also for EdDSALegacy: gpg writes it so
}

// describeKey fills in the algorithm and its size or curve from the
// algorithm number and the start of the key material.
func describeKey(key *OpenPGPKey, algorithmID int, material []byte) {
	known, ok := algorithms[algorithmID]
	if !ok {
		key.Algorithm = fmt.Sprintf("OpenPGP algorithm %d", algorithmID)
		return
	}
	key.Algorithm, key.CanSign = known.name, known.signs
	switch algorithmID {
	case 1, 2, 3, 16, 17, 20:
		// RSA's first number is the modulus n, DSA's and Elgamal's the
		// prime p: an "MPI", whose first two bytes give its size in bits.
		if len(material) >= 2 {
			key.Bits = int(binary.BigEndian.Uint16(material))
		}
	case 18, 19, 22:
		// The curve's object identifier comes first, after its length.
		if len(material) >= 1 && len(material) >= 1+int(material[0]) {
			oid := hex.EncodeToString(material[1 : 1+int(material[0])])
			if curve, ok := curveOIDs[oid]; ok {
				key.Curve, key.Bits = curve.name, curve.bits
			} else {
				key.Curve = "curve " + oid
			}
		}
		if algorithmID == 22 { // EdDSALegacy is Ed25519 (or, rarely, Ed448)
			key.Algorithm, key.Curve = key.Curve, ""
		}
	case 27:
		key.Bits = 256
	case 28:
		key.Bits = 448
	}
}

// applySignature reads what a signature says about the key it follows:
// a revocation, or for a self-signature (made by the primary key itself)
// the key's flags and expiry. Where a key has several self-signatures
// the newest is used, as OpenPGP software does. Signatures made by other
// keys (people vouching for the key) are passed over.
func (primary *keyState) applySignature(about *keyState, body []byte) {
	signature, err := readSignature(body)
	if err != nil {
		return
	}
	self := signature.issuer == "" ||
		strings.HasSuffix(primary.key.Fingerprint, signature.issuer) ||
		strings.HasPrefix(primary.key.Fingerprint, signature.issuer)
	if !self {
		return
	}
	switch {
	case signature.kind == sigKeyRevocation && about == primary:
		primary.key.Revoked = true
	case signature.kind == sigCertificationRevocation && about == primary && primary.nameCurrent:
		primary.nameRevoked = true
	case signature.kind == sigSubkeyRevocation && about != primary:
		about.key.Revoked = true
	case signature.kind == sigDirectKey && about == primary:
		// A signature on the key alone. It adds what it states and
		// clears nothing: Debian's keys carry several, with no expiry,
		// made just after the user ID's signature that sets one.
		if signature.expiresAfter > 0 {
			about.key.Expires = about.key.Created.Add(time.Duration(signature.expiresAfter) * time.Second)
		}
		if signature.hasFlags {
			about.key.CanSign = signature.flags&0x02 != 0
		}
	case signature.kind >= sigCertificationFirst && signature.kind <= sigCertificationLast && about == primary,
		signature.kind == sigSubkeyBinding && about != primary:
		// The newest of these is the key's current state: an expiry left
		// out there means none.
		if signature.created.Before(about.newestSelf) {
			return
		}
		about.newestSelf = signature.created
		about.key.Expires = time.Time{}
		if signature.expiresAfter > 0 {
			about.key.Expires = about.key.Created.Add(time.Duration(signature.expiresAfter) * time.Second)
		}
		if signature.hasFlags {
			// 0x02: "may be used to sign data". A primary key with only
			// 0x01 ("certify") signs its subkeys, not packages.
			about.key.CanSign = signature.flags&0x02 != 0
		}
	}
}

// signature is what is read from a signature packet.
type signature struct {
	kind         int
	created      time.Time
	expiresAfter uint32 // the key's lifetime in seconds, 0 for none
	flags        byte
	hasFlags     bool
	issuer       string // key ID or fingerprint, upper-case hexadecimal; "" if not given
}

// readSignature reads a signature packet's type and, for versions 4 and
// 6, the subpackets that matter here (RFC 9580, section 5.2.3).
func readSignature(body []byte) (signature, error) {
	s := signature{}
	if len(body) < 1 {
		return s, errors.New("signature cut short")
	}
	switch body[0] {
	case 3: // old signatures: the type is all that is needed
		if len(body) < 3 {
			return s, errors.New("signature cut short")
		}
		s.kind = int(body[2])
		return s, nil
	case 4, 5, 6:
	default:
		return s, errors.New("signature version not known")
	}
	if len(body) < 4 {
		return s, errors.New("signature cut short")
	}
	s.kind = int(body[1])
	rest := body[4:]
	// Version 4 gives the subpacket areas' lengths in two bytes, 5 and 6
	// in four. The hashed area is protected by the signature; the
	// unhashed one is only used for the issuer, which is a hint.
	for area := 0; area < 2; area++ {
		var length int
		if body[0] == 4 {
			if len(rest) < 2 {
				return s, errors.New("signature cut short")
			}
			length, rest = int(binary.BigEndian.Uint16(rest)), rest[2:]
		} else {
			if len(rest) < 4 {
				return s, errors.New("signature cut short")
			}
			length, rest = int(binary.BigEndian.Uint32(rest)), rest[4:]
		}
		if length < 0 || len(rest) < length {
			return s, errors.New("signature cut short")
		}
		readSubpackets(&s, rest[:length], area == 0)
		rest = rest[length:]
	}
	return s, nil
}

// readSubpackets reads one subpacket area.
func readSubpackets(s *signature, area []byte, hashed bool) {
	for len(area) > 0 {
		length, header := 0, 0
		switch first := int(area[0]); {
		case first < 192:
			length, header = first, 1
		case first < 255:
			if len(area) < 2 {
				return
			}
			length, header = (first-192)<<8+int(area[1])+192, 2
		default:
			if len(area) < 5 {
				return
			}
			length, header = int(binary.BigEndian.Uint32(area[1:5])), 5
		}
		if length < 1 || len(area) < header+length {
			return
		}
		kind, data := area[header]&0x7f, area[header+1:header+length]
		area = area[header+length:]
		switch {
		case kind == 2 && hashed && len(data) == 4: // signature creation time
			s.created = time.Unix(int64(binary.BigEndian.Uint32(data)), 0).UTC()
		case kind == 9 && hashed && len(data) == 4: // key expiration time
			s.expiresAfter = binary.BigEndian.Uint32(data)
		case kind == 27 && hashed && len(data) >= 1: // key flags
			s.flags, s.hasFlags = data[0], true
		case kind == 16 && len(data) == 8 && s.issuer == "": // issuer key ID
			s.issuer = strings.ToUpper(hex.EncodeToString(data))
		case kind == 33 && len(data) > 1: // issuer fingerprint: a version byte, then the fingerprint
			s.issuer = strings.ToUpper(hex.EncodeToString(data[1:]))
		}
	}
}
