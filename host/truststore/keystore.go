package truststore

// Java keystores: each Java installation's own list of trusted
// CAs, lib/security/cacerts. Java has used two formats for it:
//
//   - JKS, Java's own format, up to Java 17 (and in Red Hat's system copy,
//     /etc/pki/ca-trust/extracted/java/cacerts). Trusted certificates are
//     stored as plain DER; only a checksum at the end uses the password,
//     and it is not checked here.
//   - PKCS #12 without a password, from Java 18: the certificates are
//     stored unencrypted, so no password is needed.
//
// A PKCS #12 file whose certificates are encrypted (an older or hand-made
// keystore with a password) is not read: passwords are not guessed.
//
// The Go standard library reads neither format, and
// golang.org/x/crypto/pkcs12 reads only one key and certificate, so these
// are small readers of our own.

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/host/regularfile"
)

// Kinds of Java store.
const (
	KindJavaCACerts     = "Java cacerts"
	KindJavaJSSECACerts = "Java jssecacerts"
)

// errEncrypted means a keystore's certificates are encrypted with a
// password.
var errEncrypted = errors.New("its certificates are encrypted with a password, which is not guessed")

// AddJavaStore reads a Java installation's trust store and adds it as a
// store used by that installation (home). Java uses
// lib/security/jssecacerts instead of cacerts when it exists (Java 8 JDKs
// keep both under jre/). Nothing is added if neither exists. locate is nil,
// except for a Java inside a container, where it says where to read a file
// as the container sees it (containers.View.Locate).
func (r *Result) AddJavaStore(root, home string, locate func(path string) string) {
	for _, folder := range []string{"lib/security", "jre/lib/security"} {
		for _, name := range []string{"jssecacerts", "cacerts"} {
			path := filepath.Join(home, folder, name)
			disk := filepath.Join(root, path)
			if locate != nil {
				disk = locate(path)
			}
			data, err := regularfile.Read(disk)
			if os.IsNotExist(err) {
				continue
			}
			kind := KindJavaCACerts
			if name == "jssecacerts" {
				kind = KindJavaJSSECACerts
			}
			if err != nil {
				r.Problems = append(r.Problems, "could not read the Java trust store "+path+": "+err.Error())
				return
			}
			certificates, format, err := parseKeystore(data)
			var partly *partError
			if errors.As(err, &partly) {
				r.Problems = append(r.Problems, "Java trust store "+path+": "+err.Error()) // the rest is used
			} else if err != nil {
				r.Problems = append(r.Problems, "could not read the Java trust store "+path+" ("+format+"): "+err.Error())
				return
			}
			// Linux distributions often link every Java's cacerts to one
			// shared file (Debian: /etc/ssl/certs/java/cacerts); the store
			// is named by that file, and the links are listed with it.
			store := Store{Kind: kind, Path: path, Note: "Java's own list of trusted CAs (" + format + ")",
				JavaHomes: []string{home}, Certificates: unique(certificates)}
			real := path
			if locate == nil {
				real = realPath(root, path)
			} else if relative, err := filepath.Rel(filepath.Join(root, "."), disk); err == nil {
				real = filepath.Join("/", relative)
			}
			if real != path {
				store.Path, store.AlsoAt = real, []string{path}
			}
			r.addStore(store)
			return // the first found is the one Java uses
		}
	}
}

// realPath follows symbolic links to the file's real name (without the
// root folder); the path itself if that cannot be done.
func realPath(root, path string) string {
	resolved, err := filepath.EvalSymlinks(filepath.Join(root, path))
	if err != nil {
		return path
	}
	relative, err := filepath.Rel(filepath.Join(root, "."), resolved)
	if err != nil || strings.HasPrefix(relative, "..") {
		return path
	}
	if root == "" { // Windows: the path keeps its drive
		return resolved
	}
	return string(filepath.Separator) + relative
}

// parseKeystore reads the trusted certificates of a JKS or PKCS #12
// keystore, and names the format.
func parseKeystore(data []byte) (certificates []*x509.Certificate, format string, err error) {
	switch {
	case len(data) >= 4 && binary.BigEndian.Uint32(data) == 0xFEEDFEED:
		certificates, err = parseJKS(data)
		return certificates, "JKS", err
	case len(data) >= 4 && binary.BigEndian.Uint32(data) == 0xCECECECE:
		certificates, err = parseJKS(data)
		return certificates, "JCEKS", err
	case len(data) > 0 && data[0] == 0x30:
		certificates, err = parsePKCS12(data)
		return certificates, "PKCS #12", err
	}
	return nil, "unknown format", fmt.Errorf("neither JKS nor PKCS #12")
}

// jksReader reads JKS's big-endian fields one after another.
type jksReader struct {
	data []byte
	err  error
}

func (j *jksReader) take(n int) []byte {
	if j.err != nil {
		return nil
	}
	if n < 0 || n > len(j.data) {
		j.err = errors.New("the file ends too early")
		return nil
	}
	part := j.data[:n]
	j.data = j.data[n:]
	return part
}

func (j *jksReader) uint32() uint32 {
	if part := j.take(4); part != nil {
		return binary.BigEndian.Uint32(part)
	}
	return 0
}

func (j *jksReader) text() string {
	if part := j.take(2); part != nil {
		return string(j.take(int(binary.BigEndian.Uint16(part))))
	}
	return ""
}

// parseJKS reads a JKS (or JCEKS) keystore:
//
//	magic, version (1 or 2), entry count, then each entry:
//	  tag (1 private key, 2 trusted certificate, 3 secret key), alias, date (8 bytes),
//	  tag 1: key (length + bytes), certificate chain (count, then certificates)
//	  tag 2: one certificate
//	  each certificate: type ("X.509", version 2 only), length, DER
//	and a 20-byte checksum.
//
// Only trusted certificates (tag 2) are returned: a private key's chain
// is not trusted by being there.
func parseJKS(data []byte) ([]*x509.Certificate, error) {
	j := &jksReader{data: data}
	j.uint32() // magic
	version := j.uint32()
	if version != 1 && version != 2 {
		return nil, fmt.Errorf("unknown JKS version %d", version)
	}
	certificate := func() []byte {
		if version == 2 {
			j.text() // "X.509"
		}
		return j.take(int(j.uint32()))
	}

	certificates := []*x509.Certificate{}
	unreadable := []string{}
	count := j.uint32()
	for i := uint32(0); i < count && j.err == nil; i++ {
		tag := j.uint32()
		alias := j.text()
		j.take(8) // date added
		switch tag {
		case 1: // a private key and its chain: skipped
			j.take(int(j.uint32()))
			for chain := j.uint32(); chain > 0 && j.err == nil; chain-- {
				certificate()
			}
		case 2:
			der := certificate()
			if j.err != nil {
				break
			}
			parsed, err := x509.ParseCertificate(der)
			if err != nil { // one bad certificate does not spoil the rest
				unreadable = append(unreadable, fmt.Sprintf("%s (%v)", alias, err))
				continue
			}
			certificates = append(certificates, parsed)
		default: // a JCEKS secret key is a serialised Java object, which cannot be skipped
			return certificates, fmt.Errorf("entry %d is not a certificate (type %d); the rest was not read", i+1, tag)
		}
	}
	if j.err == nil && len(unreadable) > 0 {
		return certificates, &partError{unreadable}
	}
	return certificates, j.err
}

// partError means some certificates could not be read; the others were.
type partError struct{ unreadable []string }

func (e *partError) Error() string {
	return pluralCertificates(len(e.unreadable)) + " could not be read: " + strings.Join(e.unreadable, "; ")
}

// PKCS #12 object identifiers.
var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidCertBag       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidX509Cert      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	// Java marks the certificates it trusts with this attribute (its
	// value lists the uses; "any" for cacerts).
	oidJavaTrusted = asn1.ObjectIdentifier{2, 16, 840, 1, 113894, 746875, 1, 1}
)

// parsePKCS12 reads the certificates of a PKCS #12 file whose
// certificates are not encrypted:
//
//	PFX { version, authSafe ContentInfo { data, [0] OCTET STRING {
//	  SEQUENCE OF ContentInfo { data, [0] OCTET STRING {
//	    SEQUENCE OF SafeBag { bagId, [0] bagValue, attributes } } } } }, [macData] }
//
// A certificate bag (bagId certBag) holds { x509Certificate, [0] OCTET
// STRING DER }. If any certificate carries Java's "trusted" attribute,
// only those are returned (the others belong to a private key's chain);
// otherwise all are.
func parsePKCS12(data []byte) ([]*x509.Certificate, error) {
	pfx, err := children(data, 1)
	if err != nil {
		return nil, err
	}
	fields, err := children(pfx[0].Bytes, 2)
	if err != nil {
		return nil, err
	}
	contents, err := dataContent(fields[1])
	if err != nil {
		return nil, err
	}
	safes, err := children(contents, 0) // the AuthenticatedSafe sequence
	if err != nil || len(safes) == 0 {
		return nil, errors.New("no contents")
	}
	parts, err := children(safes[0].Bytes, 0)
	if err != nil {
		return nil, err
	}

	trusted, others := []*x509.Certificate{}, []*x509.Certificate{}
	unreadable := []string{}
	encrypted := false
	for _, part := range parts {
		safeContents, err := dataContent(part)
		if errors.Is(err, errEncrypted) {
			encrypted = true
			continue
		}
		if err != nil {
			return nil, err
		}
		bags, err := children(safeContents, 1)
		if err != nil {
			return nil, err
		}
		list, err := children(bags[0].Bytes, 0)
		if err != nil {
			return nil, err
		}
		for _, bag := range list {
			certificate, isTrusted, err := certificateBag(bag)
			if err != nil { // one bad certificate does not spoil the rest
				unreadable = append(unreadable, err.Error())
				continue
			}
			if certificate == nil {
				continue // a key, or something else
			}
			if isTrusted {
				trusted = append(trusted, certificate)
			} else {
				others = append(others, certificate)
			}
		}
	}
	var partly error
	if len(unreadable) > 0 {
		partly = &partError{unreadable}
	}
	if len(trusted) > 0 {
		return trusted, partly
	}
	if len(others) == 0 && encrypted {
		return nil, errEncrypted
	}
	return others, partly
}

// dataContent returns what a "data" ContentInfo holds: the bytes of its
// OCTET STRING. An "encryptedData" one gives errEncrypted.
func dataContent(contentInfo asn1.RawValue) ([]byte, error) {
	fields, err := children(contentInfo.Bytes, 2)
	if err != nil {
		return nil, err
	}
	var contentType asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(fields[0].FullBytes, &contentType); err != nil {
		return nil, err
	}
	switch {
	case contentType.Equal(oidEncryptedData):
		return nil, errEncrypted
	case !contentType.Equal(oidData):
		return nil, fmt.Errorf("unexpected content type %s", contentType)
	}
	inner, err := children(fields[1].Bytes, 1) // inside [0]
	if err != nil {
		return nil, err
	}
	if inner[0].Tag != asn1.TagOctetString || inner[0].IsCompound {
		return nil, errors.New("contents not in DER form")
	}
	return inner[0].Bytes, nil
}

// certificateBag reads one SafeBag; certificate is nil if it is not an
// X.509 certificate bag.
func certificateBag(bag asn1.RawValue) (certificate *x509.Certificate, trusted bool, err error) {
	fields, err := children(bag.Bytes, 2)
	if err != nil {
		return nil, false, err
	}
	var bagID asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(fields[0].FullBytes, &bagID); err != nil || !bagID.Equal(oidCertBag) {
		return nil, false, nil
	}
	value, err := children(fields[1].Bytes, 1) // inside [0]: CertBag
	if err != nil {
		return nil, false, err
	}
	certBag, err := children(value[0].Bytes, 2)
	if err != nil {
		return nil, false, err
	}
	var certType asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(certBag[0].FullBytes, &certType); err != nil || !certType.Equal(oidX509Cert) {
		return nil, false, nil
	}
	der, err := children(certBag[1].Bytes, 1) // inside [0]: OCTET STRING
	if err != nil {
		return nil, false, err
	}
	certificate, err = x509.ParseCertificate(der[0].Bytes)
	if err != nil {
		return nil, false, err
	}
	if len(fields) > 2 { // attributes: SET OF { type, SET OF value }
		attributes, _ := children(fields[2].Bytes, 0)
		for _, attribute := range attributes {
			if parts, err := children(attribute.Bytes, 1); err == nil {
				var attributeType asn1.ObjectIdentifier
				if _, err := asn1.Unmarshal(parts[0].FullBytes, &attributeType); err == nil && attributeType.Equal(oidJavaTrusted) {
					trusted = true
				}
			}
		}
	}
	return certificate, trusted, nil
}
