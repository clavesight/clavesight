// Package keyfiles describes private key files from their public part
// only: what kind of key, how big, and whether it is protected by a
// password. The secret part is never read.
//
// How (decided with the user, 2026-12-13): a private key file keeps some
// public facts before its secret, and the file is read one byte at a
// time, stopping there:
//
//   - PEM's text label ("-----BEGIN RSA PRIVATE KEY-----") and headers
//     ("Proc-Type: 4,ENCRYPTED" marks OpenSSL's older encrypted form);
//   - PKCS #1 RSA and OpenSSL's DSA form: the modulus (RSA) or p (DSA),
//     which are public and come first, give the size;
//   - PKCS #8: the algorithm's identifier (and the curve, or for RSA the
//     modulus) comes before the key; an encrypted PKCS #8 file says only
//     that it is encrypted;
//   - SEC1 EC ("EC PRIVATE KEY"): the secret comes right after the
//     version, so not even its length is read. The curve is known from
//     the length of the whole structure, which differs by curve (P-256
//     keys are 119 bytes, P-384 164...), or from an "EC PARAMETERS" block
//     before the key, which names it. OpenSSL labels a key on China's SM2
//     curve "SM2 PRIVATE KEY". Without a label or a block (a DER file) it
//     cannot be told from P-256, whose keys are as long;
//   - OpenSSH's own format and PuTTY's .ppk keep the public key in clear
//     before the private part, even when the private part is encrypted;
//   - Dropbear's own format starts with the kind of key and its public part,
//     except for Ed25519, where only the kind is read.
//
// PEM's base64 text decodes three bytes at a time, so a read can end up to
// two bytes past what is needed: each place it stops was checked to have
// structure or public bytes there, never secret ones.
//
// An SSH key with its public key beside it (id_ed25519 and
// id_ed25519.pub) is described from the .pub file, and the key file is
// not opened at all.
package keyfiles

import (
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/sshkey"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// Key describes one private key file.
type Key struct {
	// Format is the file's form: "PKCS #8", "PKCS #1", "SEC1",
	// "OpenSSL DSA", "OpenSSH", "PuTTY", "Dropbear", or "SSH" for a key described
	// from its .pub file.
	Format string

	// Algorithm is the key's kind as the certificate reports name it
	// ("RSA", "ECDSA", "DSA", "Ed25519", "ML-DSA-65"...), with Bits and
	// Curve where they apply. "" if it cannot be known without the
	// secret (an encrypted PKCS #8 file).
	Algorithm string
	Bits      int
	Curve     string

	// SSHType ("ssh-ed25519") and SHA256Fingerprint (as "ssh-keygen -l"
	// shows it) are for SSH keys.
	SSHType           string
	SHA256Fingerprint string

	// Encrypted is Yes or No: whether a password protects the key. ""
	// when not known (the key file itself was not opened).
	Encrypted string

	// From names the .pub file the key was described from, if it was.
	From string

	// PEM is true for a key in PEM text, which other blocks (certificates)
	// may follow in the same file.
	PEM bool

	// Before is the text of the certificates that come before the key in its
	// file, as PEM ("" for none, and only from Describe): what follows the key
	// is not read, as the key would have to be.
	Before string
}

// The values of Key.Encrypted.
const (
	Yes = "yes"
	No  = "no"
)

// ErrNotKey means the file is not a private key in a form described here.
var ErrNotKey = errors.New("not a private key in a known form")

// maxFile is the largest file read: key files are a few kilobytes.
const maxFile = 1 << 20

// keyExtensions are the file name endings that mean a private key.
var keyExtensions = map[string]bool{".key": true, ".p8": true, ".pk8": true, ".ppk": true}

// MayBeKey says, by its name, whether a file is likely a private key:
// .key, .p8, .pk8 (PKCS #8), .ppk (PuTTY), or an SSH key such as id_rsa or
// id_ed25519 (not its .pub), or Dropbear's dropbear_rsa_host_key. Certificate files (.pem, .der...) can hold a
// key too; Read tells.
func MayBeKey(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	if keyExtensions[filepath.Ext(name)] {
		return true
	}
	if strings.HasPrefix(name, "dropbear_") && strings.HasSuffix(name, "_host_key") {
		return true
	}
	return strings.HasPrefix(name, "id_") && !strings.Contains(name, ".")
}

// Describe describes a key file: from the SSH public key beside it, if
// there is one, without opening the key file; otherwise with Read.
func Describe(path string) (Key, error) {
	public := path + ".pub"
	if info, err := os.Stat(public); err == nil && info.Mode().IsRegular() && info.Size() < 64*1024 {
		if data, err := regularfile.Read(public); err == nil {
			if report, ok := sshkey.ParseFile(data); ok {
				key := fromSSH(report)
				key.Format, key.From = "SSH", public
				return key, nil
			}
		}
	}
	return read(path, true)
}

// Read describes a key file from its public part, reading it a byte at a
// time and stopping before the secret. ErrNotKey means it is not a key in
// a known form (a certificate, say).
func Read(path string) (Key, error) { return read(path, false) }

// read is Read. pastCertificates also looks for the key behind certificates at
// the start of the file, which is slow in a long list of them, and so only for
// a file whose name says that it is a key.
func read(path string, pastCertificates bool) (Key, error) {
	if err := regularfile.Check(path); err != nil {
		return Key{}, err
	}
	file, err := regularfile.Open(path)
	if err != nil {
		return Key{}, err
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || info.Size() > maxFile || info.Size() == 0 {
		return Key{}, ErrNotKey
	}
	key, err := readKey(&fileBytes{file: file, pastCertificates: pastCertificates})
	if err == io.EOF || err == io.ErrUnexpectedEOF || err == errEndOfBlock {
		err = ErrNotKey // it ended too soon: damaged, or not a key
	}
	return key, err
}

// readKey tells the file's form from its first byte: 0x30 starts DER (a
// SEQUENCE), and 0 a length in Dropbear's form; anything else is read as text (PEM or PuTTY).
func readKey(f *fileBytes) (Key, error) {
	first, err := f.next()
	if err != nil {
		return Key{}, err
	}
	f.unread(first)
	if first == tagSequence {
		return parseDER(f, "")
	}
	if first == 0 {
		return parseDropbear(f)
	}
	line, err := f.line()
	if err != nil {
		return Key{}, err
	}
	if strings.HasPrefix(line, "PuTTY-User-Key-File-") {
		return parsePuTTY(f)
	}
	return readPEM(f, line)
}

// maxLinesBefore is how many lines of text (such as OpenSSL's "Bag
// Attributes") may come before the BEGIN line.
const maxLinesBefore = 50

// beginLabel reads lines, starting with line, until a BEGIN line, and
// gives its label ("RSA PRIVATE KEY").
func beginLabel(f *fileBytes, line string) (string, error) {
	for i := 0; i < maxLinesBefore; i++ {
		if label, ok := strings.CutPrefix(strings.TrimSpace(line), "-----BEGIN "); ok {
			label, ok = strings.CutSuffix(label, "-----")
			if !ok {
				return "", ErrNotKey
			}
			return label, nil
		}
		var err error
		if line, err = f.line(); err != nil {
			return "", err
		}
	}
	return "", ErrNotKey
}

// readPEM reads a PEM file whose first line is line.
func readPEM(f *fileBytes, line string) (Key, error) {
	key, err := readPEMKey(f, line)
	key.PEM = err == nil
	return key, err
}

// certificateLabels are the labels of the certificates that may come before a
// key.
var certificateLabels = []string{"CERTIFICATE", "TRUSTED CERTIFICATE"}

// passCertificates reads the certificates at the start of a file, the first of
// which has begun, up to the BEGIN line of something else. It gives their text
// and that line.
func passCertificates(f *fileBytes, label string) (text, next string, err error) {
	var kept strings.Builder
	line := "-----BEGIN " + label + "-----"
	for {
		kept.WriteString(line + "\n")
		if line, err = f.line(); err != nil {
			return "", "", err
		}
		line = strings.TrimSpace(line)
		if other, begins := strings.CutPrefix(line, "-----BEGIN "); begins && !slices.Contains(certificateLabels, strings.TrimSuffix(other, "-----")) {
			return kept.String(), line, nil
		}
	}
}

// readPEMKey does readPEM's work.
func readPEMKey(f *fileBytes, line string) (Key, error) {
	label, err := beginLabel(f, line)
	if err != nil {
		return Key{}, err
	}
	if f.pastCertificates && slices.Contains(certificateLabels, label) {
		before, next, err := passCertificates(f, label)
		if err != nil {
			return Key{}, err
		}
		f.pastCertificates = false
		key, err := readPEMKey(f, next)
		key.Before = before
		return key, err
	}

	// "openssl ecparam -genkey" writes the curve in a block of its own
	// before the key ("SM2 PARAMETERS" for that curve), and "openssl
	// dsaparam -genkey" DSA's public numbers.
	named, paramsCurve := false, "" // whether a block named the curve, and its name if known here
	switch label {
	case "EC PARAMETERS", "SM2 PARAMETERS", "DSA PARAMETERS", "DH PARAMETERS":
		block := &pemBytes{text: f}
		if length, err := expect(block, tagOID); err == nil {
			if oid, err := readN(block, length); err == nil {
				named, paramsCurve = true, curves[oidText(oid)].name
			}
		}
		for i := 0; ; i++ { // the rest of the block (public parameters)
			if _, err := block.next(); err == errEndOfBlock {
				break
			} else if err != nil || i > 4096 {
				return Key{}, ErrNotKey
			}
		}
		if _, err := f.line(); err != nil { // the rest of the END line
			return Key{}, err
		}
		next, err := f.line()
		if err != nil {
			return Key{}, err
		}
		if label, err = beginLabel(f, next); err != nil {
			return Key{}, err
		}
	}

	switch label {
	case "RSA PRIVATE KEY", "DSA PRIVATE KEY", "EC PRIVATE KEY", "SM2 PRIVATE KEY", "PRIVATE KEY",
		"ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY":
	default:
		return Key{}, ErrNotKey // a certificate, a public key...
	}

	if label == "SM2 PRIVATE KEY" { // SEC1's form; the label names the curve
		label, named, paramsCurve = "EC PRIVATE KEY", true, "SM2"
	}

	carry, encrypted, err := pemHeaders(f)
	if err != nil {
		return Key{}, err
	}
	family := map[string]string{"RSA PRIVATE KEY": "RSA", "DSA PRIVATE KEY": "DSA", "EC PRIVATE KEY": "ECDSA"}[label]
	switch {
	case encrypted:
		// OpenSSL's older encrypted form: the label says what kind.
		key := Key{Format: "PEM (OpenSSL's older encrypted form)", Algorithm: family, Encrypted: Yes}
		if family == "ECDSA" && paramsCurve != "" {
			key.Curve, key.Bits = paramsCurve, curveBits(paramsCurve)
		}
		return key, nil
	case label == "ENCRYPTED PRIVATE KEY":
		return Key{Format: "PKCS #8", Encrypted: Yes}, nil
	}

	block := &pemBytes{text: f, carry: carry}
	if label == "OPENSSH PRIVATE KEY" {
		return parseOpenSSH(block)
	}
	key, err := parseDER(block, label)
	if err == nil && key.Format == "SEC1" && named {
		// Also when the curve has no name here: its length would then be
		// taken for another curve's.
		key.Curve, key.Bits = paramsCurve, curveBits(paramsCurve)
	}
	return key, err
}

// lookahead is how many characters of a line after the BEGIN line are read
// to tell a header from base64 text: "Proc-Typ" and "DEK-Info" show a "-"
// within it, which base64 never has. Eight characters are six bytes, all
// structure in every key form.
const lookahead = 8

// pemHeaders reads the header lines after a BEGIN line, if any, and gives
// the first characters of the base64 text (to be decoded first) and
// whether the headers say the key is encrypted. An encrypted key's text is
// not read at all.
func pemHeaders(f *fileBytes) (carry []byte, encrypted bool, err error) {
	for headers := 0; headers < 10; headers++ {
		chars := []byte{}
		for len(chars) < lookahead {
			c, err := f.next()
			if err != nil {
				return nil, false, err
			}
			if (c == '\n' || c == '\r') && len(chars) == 0 {
				continue // a blank line
			}
			chars = append(chars, c)
			if !isBase64(c) {
				break
			}
		}
		if allBase64(chars) {
			return chars, encrypted, nil
		}
		// A header line: read the rest of it.
		f.back = append([]byte{}, chars...)
		header, err := f.line()
		if err != nil {
			return nil, false, err
		}
		name, value, _ := strings.Cut(header, ":")
		switch strings.TrimSpace(name) {
		case "Proc-Type":
			encrypted = strings.Contains(value, "ENCRYPTED")
		case "DEK-Info":
			if encrypted {
				return nil, true, nil // the key follows: stop here
			}
		default:
			if strings.HasPrefix(header, "-----") {
				return nil, false, ErrNotKey // an empty block
			}
		}
	}
	return nil, false, ErrNotKey
}

// allBase64 says whether every character is a base64 one.
func allBase64(chars []byte) bool {
	for _, c := range chars {
		if !isBase64(c) {
			return false
		}
	}
	return len(chars) > 0
}

// ---------------------------------------------------------------------------
// DER key forms: PKCS #1, OpenSSL's DSA, SEC1 and PKCS #8
// ---------------------------------------------------------------------------

// parseDER reads a key's DER bytes up to its public part. label is the
// PEM label, or "" for a DER file, whose form is told from its start.
func parseDER(s source, label string) (Key, error) {
	outer, err := expect(s, tagSequence)
	if err != nil {
		return Key{}, err
	}
	if label == "EC PRIVATE KEY" {
		// SEC1: the version and then the secret follow, so nothing more is
		// read (see sec1).
		return sec1(outer), nil
	}
	tag, err := s.next()
	if err != nil {
		return Key{}, err
	}
	if tag == tagSequence {
		// An encrypted PKCS #8 file starts with the encryption's
		// algorithm identifier (an OID); a certificate does not.
		if _, err := readLength(s); err != nil {
			return Key{}, err
		}
		if inner, err := s.next(); err != nil || inner != tagOID {
			return Key{}, ErrNotKey
		}
		return Key{Format: "PKCS #8", Encrypted: Yes}, nil
	}

	// The version: 0, or 1 for SEC1 and PKCS #8 with its public key.
	if tag != tagInteger {
		return Key{}, ErrNotKey
	}
	if length, err := readLength(s); err != nil || length != 1 {
		return Key{}, ErrNotKey
	}
	version, err := s.next()
	if err != nil {
		return Key{}, err
	}
	next, err := s.next()
	if err != nil {
		return Key{}, err
	}
	switch {
	case next == tagSequence && version <= 1 && (label == "" || label == "PRIVATE KEY"):
		return parsePKCS8(s)
	case next == tagInteger && version == 0 && label != "PRIVATE KEY":
		return parsePKCS1(s, label)
	case next == tagOctetString && version == 1 && label == "":
		// SEC1 in a DER file: the 0x04 read here is the secret's tag,
		// structure only.
		return sec1(outer), nil
	}
	return Key{}, ErrNotKey
}

// parsePKCS1 reads a PKCS #1 RSA key or OpenSSL's DSA key, from just after
// the second INTEGER's tag: that INTEGER is RSA's modulus or DSA's p, both
// public, and gives the size. In a DER file, the next INTEGER tells the
// two apart: RSA's public exponent is a few bytes, DSA's q 20 or more.
func parsePKCS1(s source, label string) (Key, error) {
	length, err := readLength(s)
	if err != nil {
		return Key{}, err
	}
	bits, read, err := integerBits(s, length)
	if err != nil {
		return Key{}, err
	}
	rsa := Key{Format: "PKCS #1", Algorithm: "RSA", Bits: bits, Encrypted: No}
	dsa := Key{Format: "OpenSSL DSA", Algorithm: "DSA", Bits: bits, Encrypted: No}
	switch label {
	case "RSA PRIVATE KEY":
		return rsa, nil
	case "DSA PRIVATE KEY":
		return dsa, nil
	}
	if err := skip(s, length-read); err != nil { // the rest of the modulus or p
		return Key{}, err
	}
	second, err := expect(s, tagInteger)
	if err != nil {
		return Key{}, err
	}
	if second <= 8 {
		return rsa, nil
	}
	return dsa, nil
}

// sec1 describes a SEC1 EC key from its total length alone (see the
// package comment): each curve's keys, written the usual way with the
// curve and the public key, have a length of their own. These were
// measured from keys OpenSSL makes. Two lengths are shared: SM2's keys are as
// long as P-256's, and brainpool's "t1" curves as their "r1" ones; the usual
// one is named.
func sec1(length int) Key {
	key := Key{Format: "SEC1", Algorithm: "ECDSA", Encrypted: No}
	curve := map[int]string{
		95: "P-192", 104: "P-224", 119: "P-256", 164: "P-384", 220: "P-521",
		116: "secp256k1", 120: "brainpoolP256r1", 168: "brainpoolP384r1", 218: "brainpoolP512r1",
	}[length]
	key.Curve, key.Bits = curve, curveBits(curve)
	return key
}

// parsePKCS8 reads a PKCS #8 key from just after the algorithm
// identifier's SEQUENCE tag: the algorithm's OID, then its parameters
// (the curve; DSA's or Diffie-Hellman's p), and for RSA the start of the RSA key inside, whose
// modulus comes first. It stops there.
func parsePKCS8(s source) (Key, error) {
	idLength, err := readLength(s)
	if err != nil {
		return Key{}, err
	}
	oidLength, err := expect(s, tagOID)
	if err != nil {
		return Key{}, err
	}
	oid, err := readN(s, oidLength)
	if err != nil {
		return Key{}, err
	}
	params := idLength - 2 - oidLength // what follows the OID in the identifier
	key := Key{Format: "PKCS #8", Encrypted: No}
	algorithm, known := algorithms[oidText(oid)]
	if !known {
		key.Algorithm = "not known (" + oidText(oid) + ")"
		return key, nil
	}
	key.Algorithm = algorithm

	switch algorithm {
	case "ECDSA", "SM2":
		if params > 0 {
			if length, err := expect(s, tagOID); err == nil {
				if curveOID, err := readN(s, length); err == nil {
					key.Curve = curves[oidText(curveOID)].name
					key.Bits = curves[oidText(curveOID)].bits
				}
			}
		}
	case "DSA", "DH":
		// Both start with the prime p, which is public and gives the size.
		if params > 0 {
			if _, err := expect(s, tagSequence); err != nil {
				return key, nil
			}
			if length, err := expect(s, tagInteger); err == nil {
				key.Bits, _, _ = integerBits(s, length)
			}
		}
	case "RSA":
		// The parameters (NULL, or RSA-PSS's), then the RSA key in an
		// OCTET STRING: a SEQUENCE, version 0, and the modulus.
		if err := skip(s, params); err != nil {
			return key, nil
		}
		if _, err := expect(s, tagOctetString); err != nil {
			return key, nil
		}
		if _, err := expect(s, tagSequence); err != nil {
			return key, nil
		}
		if _, err := expect(s, tagInteger); err != nil {
			return key, nil
		}
		if _, err := s.next(); err != nil { // the version
			return key, nil
		}
		if length, err := expect(s, tagInteger); err == nil {
			key.Bits, _, _ = integerBits(s, length)
		}
	}
	return key, nil
}

// algorithms are the key algorithms' OIDs, named as the certificate
// reports name them.
var algorithms = map[string]string{
	"1.2.840.113549.1.1.1":  "RSA",
	"1.2.840.113549.1.1.10": "RSA", // RSA-PSS
	"1.2.840.10040.4.1":     "DSA",
	"1.2.840.10045.2.1":     "ECDSA",
	"1.2.156.10197.1.301":   "SM2",
	"1.3.101.110":           "X25519",
	"1.3.101.111":           "X448",
	"1.3.101.112":           "Ed25519",
	"1.3.101.113":           "Ed448",
	"1.2.840.113549.1.3.1":  "DH",
	"1.2.840.10046.2.1":     "DH",

	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",
}

// The twelve SLH-DSA parameter sets, from the certificate reader's table.
func init() {
	for oid, name := range certinfo.SLHDSAByOID {
		algorithms[oid] = name
	}
}

// curve is an elliptic curve's name (as Go names the NIST ones) and size.
type curve struct {
	name string
	bits int
}

// curves are the curves' OIDs.
var curves = map[string]curve{
	"1.2.840.10045.3.1.1":   {"P-192", 192},
	"1.3.132.0.33":          {"P-224", 224},
	"1.2.840.10045.3.1.7":   {"P-256", 256},
	"1.3.132.0.34":          {"P-384", 384},
	"1.3.132.0.35":          {"P-521", 521},
	"1.3.132.0.10":          {"secp256k1", 256},
	"1.3.36.3.3.2.8.1.1.5":  {"brainpoolP224r1", 224},
	"1.3.36.3.3.2.8.1.1.7":  {"brainpoolP256r1", 256},
	"1.3.36.3.3.2.8.1.1.8":  {"brainpoolP256t1", 256},
	"1.3.36.3.3.2.8.1.1.9":  {"brainpoolP320r1", 320},
	"1.3.36.3.3.2.8.1.1.11": {"brainpoolP384r1", 384},
	"1.3.36.3.3.2.8.1.1.12": {"brainpoolP384t1", 384},
	"1.3.36.3.3.2.8.1.1.13": {"brainpoolP512r1", 512},
	"1.3.36.3.3.2.8.1.1.14": {"brainpoolP512t1", 512},
	"1.2.156.10197.1.301":   {"SM2", 256},
}

// curveBits gives a curve's size from its name.
func curveBits(name string) int {
	for _, c := range curves {
		if c.name == name && name != "" {
			return c.bits
		}
	}
	return 0
}

// oidText turns an OID's DER bytes (without tag and length) into its
// dotted form, "" if they are not one.
func oidText(value []byte) string {
	if len(value) == 0 || len(value) > 127 {
		return ""
	}
	var oid asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(append([]byte{tagOID, byte(len(value))}, value...), &oid); err != nil {
		return ""
	}
	return oid.String()
}

// ---------------------------------------------------------------------------
// SSH key files: OpenSSH's own format and PuTTY's
// ---------------------------------------------------------------------------

// openSSHMagic starts OpenSSH's own private key format.
const openSSHMagic = "openssh-key-v1\x00"

// parseOpenSSH reads OpenSSH's own format, in which everything before the
// private part is public: the magic text, the cipher ("none" if not
// encrypted), the key derivation's name and settings, the number of keys
// and the public key. It stops after the public key.
func parseOpenSSH(s source) (Key, error) {
	magic, err := readN(s, len(openSSHMagic))
	if err != nil || string(magic) != openSSHMagic {
		return Key{}, ErrNotKey
	}
	cipher, err := sshString(s, 256)
	if err != nil {
		return Key{}, err
	}
	if _, err := sshString(s, 256); err != nil { // the key derivation's name
		return Key{}, err
	}
	if _, err := sshString(s, 4096); err != nil { // its settings (salt, rounds)
		return Key{}, err
	}
	if _, err := readN(s, 4); err != nil { // the number of keys
		return Key{}, err
	}
	blob, err := sshString(s, 64*1024)
	if err != nil {
		return Key{}, err
	}
	report, ok := sshkey.ParseBlob(blob)
	if !ok {
		return Key{}, ErrNotKey
	}
	key := fromSSH(report)
	key.Format, key.Encrypted = "OpenSSH", No
	if string(cipher) != "none" {
		key.Encrypted = Yes
	}
	return key, nil
}

// sshString reads an SSH string: a four-byte length, then that many bytes
// (at most limit).
func sshString(s source, limit int) ([]byte, error) {
	size, err := readN(s, 4)
	if err != nil {
		return nil, err
	}
	length := int(size[0])<<24 | int(size[1])<<16 | int(size[2])<<8 | int(size[3])
	if length < 0 || length > limit { // (negative: a huge one, on a 32-bit computer)
		return nil, ErrNotKey
	}
	return readN(s, length)
}

// parsePuTTY reads a PuTTY .ppk file after its first line: the
// "Encryption" line, then "Public-Lines: N" and N lines of the public key
// in base64. It stops after those; the private lines follow.
func parsePuTTY(f *fileBytes) (Key, error) {
	key := Key{Format: "PuTTY"}
	for i := 0; i < 10; i++ {
		line, err := f.line()
		if err != nil {
			return Key{}, err
		}
		name, value, _ := strings.Cut(line, ": ")
		switch name {
		case "Encryption":
			key.Encrypted = Yes
			if value == "none" {
				key.Encrypted = No
			}
		case "Public-Lines":
			count, err := strconv.Atoi(value)
			if err != nil || count < 1 || count > 64 {
				return Key{}, ErrNotKey
			}
			text := ""
			for ; count > 0; count-- {
				part, err := f.line()
				if err != nil {
					return Key{}, err
				}
				text += strings.TrimSpace(part)
			}
			blob, err := base64.StdEncoding.DecodeString(text)
			if err != nil {
				return Key{}, ErrNotKey
			}
			report, ok := sshkey.ParseBlob(blob)
			if !ok {
				return Key{}, ErrNotKey
			}
			described := fromSSH(report)
			described.Format, described.Encrypted = key.Format, key.Encrypted
			return described, nil
		}
	}
	return Key{}, ErrNotKey
}

// dropbearPublic is how many fields of the public key follow each kind of key in
// Dropbear's form. None for Ed25519: the secret comes first there.
var dropbearPublic = map[string]int{
	"ssh-rsa": 2, "ssh-dss": 4, "ssh-ed25519": 0,
	"ecdsa-sha2-nistp256": 2, "ecdsa-sha2-nistp384": 2, "ecdsa-sha2-nistp521": 2,
}

// parseDropbear reads the form of Dropbear, which has no encryption: the kind of
// key, then its fields, the public ones first. It stops after those.
func parseDropbear(s source) (Key, error) {
	kind, err := sshString(s, 32)
	if err != nil {
		return Key{}, err
	}
	fields, known := dropbearPublic[string(kind)]
	if !known {
		return Key{}, ErrNotKey
	}
	if fields == 0 {
		return Key{Format: "Dropbear", Algorithm: "Ed25519", Bits: 256, SSHType: string(kind), Encrypted: No}, nil
	}
	blob := withLength(nil, kind)
	for ; fields > 0; fields-- {
		field, err := sshString(s, 4096)
		if err != nil {
			return Key{}, err
		}
		blob = withLength(blob, field)
	}
	report, ok := sshkey.ParseBlob(blob)
	if !ok {
		return Key{}, ErrNotKey
	}
	key := fromSSH(report)
	key.Format, key.Encrypted = "Dropbear", No
	return key, nil
}

// withLength adds an SSH string to a blob.
func withLength(blob, text []byte) []byte {
	return append(binary.BigEndian.AppendUint32(blob, uint32(len(text))), text...)
}

// fromSSH turns the SSH scan's description of a public key into a Key.
func fromSSH(report sshreport.HostKeyReport) Key {
	algorithm := report.Algorithm
	if algorithm == "ssh-dss" {
		algorithm = "DSA"
	}
	return Key{
		Algorithm: algorithm, Bits: int(report.Bits), Curve: report.Curve,
		SSHType: report.KeyType, SHA256Fingerprint: report.SHA256Fingerprint,
	}
}
