package certificates

// Certificate files found by the disk search, for an inventory of the
// certificates on disk beyond those the machine presents (decided with the
// user, 2026-12-13). This file reads one such file; package hostscan
// decides which to leave out and builds the report.

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/certread"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// diskExtensions are the file name endings of certificate files:
// PEM or DER (.pem .crt .cer .cert .der) and keystores (.p12 .pfx .jks
// .keystore).
var diskExtensions = map[string]bool{
	".pem": true, ".crt": true, ".cer": true, ".cert": true, ".der": true,
	".p12": true, ".pfx": true, ".jks": true, ".keystore": true,
}

// keystoreExtensions are those read as JKS or PKCS #12.
var keystoreExtensions = map[string]bool{".p12": true, ".pfx": true, ".jks": true, ".keystore": true}

// MayBeCertificateFile says, by its name, whether a file may hold
// certificates.
func MayBeCertificateFile(path string) bool {
	return diskExtensions[strings.ToLower(filepath.Ext(path))]
}

// IsKeystore says, by its name, whether a file is a JKS or PKCS #12
// keystore.
func IsKeystore(path string) bool {
	return keystoreExtensions[strings.ToLower(filepath.Ext(path))]
}

// MaxCertificatesInFile is the most certificates a file may hold and still
// be listed: more makes it a CA bundle, a list of trusted CAs.
const MaxCertificatesInFile = 20

// DiskFile is what a certificate file holds.
type DiskFile struct {
	// Format is "PEM", "DER", "PKCS #12", "JKS" or "JCEKS".
	Format string

	Certificates []*x509.Certificate

	// PrivateKeys counts the private keys in the same file (PEM key
	// blocks, keystore key entries). They are not read.
	PrivateKeys int

	// Bundle is true when the file holds more than
	// MaxCertificatesInFile certificates (they are then not all read).
	Bundle bool

	// Encrypted is true when the certificates are encrypted with a
	// password (a PKCS #12 file), which is not guessed.
	Encrypted bool

	// Unread says why a certificate in the file, or the rest of the file,
	// could not be read, "" if all of it was. Certificates holds the others.
	Unread string
}

// ErrNotCertificateFile means the file holds no certificate.
var ErrNotCertificateFile = errors.New("no certificate in the file")

// ReadDiskFile reads a certificate file found by the disk search.
//
// A PEM file is read a line at a time. Private key blocks in it are
// counted and passed over: their lines are neither decoded nor kept. A
// file with more than MaxCertificatesInFile certificates is a CA bundle,
// and reading stops there.
func ReadDiskFile(path string) (DiskFile, error) {
	if err := regularfile.Check(path); err != nil {
		return DiskFile{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return DiskFile{}, err
	}
	if info.Size() > maxFile || info.Size() == 0 {
		return DiskFile{}, ErrNotCertificateFile
	}

	if IsKeystore(path) {
		data, err := regularfile.Read(path)
		if err != nil {
			return DiskFile{}, err
		}
		store, err := certread.ReadKeystore(data)
		switch {
		case errors.Is(err, certread.ErrEncrypted):
			return DiskFile{Format: store.Format, Encrypted: true, PrivateKeys: store.PrivateKeys}, nil
		case store.Format == "" || err == nil && len(store.Certificates) == 0:
			return DiskFile{}, ErrNotCertificateFile
		}
		result := DiskFile{Format: store.Format, Certificates: store.Certificates, PrivateKeys: store.PrivateKeys,
			Bundle: len(store.Certificates) > MaxCertificatesInFile}
		if err != nil {
			result.Unread = plainReason(err)
		}
		return result, nil
	}

	file, err := regularfile.Open(path)
	if err != nil {
		return DiskFile{}, err
	}
	defer file.Close()
	reader := bufio.NewReader(file)
	first, err := reader.Peek(1)
	if err != nil {
		return DiskFile{}, ErrNotCertificateFile
	}
	if first[0] == 0x30 { // DER: one certificate
		data, err := regularfile.Read(path)
		if err != nil {
			return DiskFile{}, err
		}
		certificate, err := certread.ParseOne(data)
		switch {
		case err == nil:
			return DiskFile{Format: "DER", Certificates: []*x509.Certificate{certificate}}, nil
		case certread.LooksLikeCertificate(data):
			return DiskFile{Format: "DER", Unread: "the certificate" + damagedText}, nil
		}
		// A request, a public key... or text that starts with "0", which is
		// the same byte.
	}
	return readPEMFile(reader)
}

// damagedText is said of a certificate Go's reader refuses: its bytes are
// damaged, or it breaks a rule of the standard (a negative serial number, say).
const damagedText = " (damaged, or in a form that is not allowed)"

// plainReason words why a keystore could not be read in full. An error of
// Go's DER reader ("asn1: syntax error: data truncated") says nothing to most
// readers beyond this.
func plainReason(err error) string {
	var syntax asn1.SyntaxError
	var structure asn1.StructuralError
	if errors.As(err, &syntax) || errors.As(err, &structure) {
		return "the file is damaged"
	}
	return err.Error()
}

// readPEMFile reads a PEM file's certificates, a line at a time.
func readPEMFile(reader *bufio.Reader) (DiskFile, error) {
	result := DiskFile{Format: "PEM"}
	var kept bytes.Buffer // the certificate blocks
	inKey := false
	certificates := 0
	for {
		line, err := reader.ReadString('\n')
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "-----BEGIN ") && strings.HasSuffix(trimmed, "PRIVATE KEY-----"):
			inKey = true
			result.PrivateKeys++
		case inKey:
			if strings.HasPrefix(trimmed, "-----END ") {
				inKey = false
			}
		default:
			if trimmed == "-----BEGIN CERTIFICATE-----" || trimmed == "-----BEGIN TRUSTED CERTIFICATE-----" {
				certificates++
				if certificates > MaxCertificatesInFile {
					return DiskFile{Format: "PEM", Bundle: true}, nil
				}
			}
			kept.WriteString(line)
		}
		if err != nil {
			break
		}
	}
	found, _ := certread.ParseCertificates(kept.Bytes())
	if certificates == 0 {
		return DiskFile{}, ErrNotCertificateFile
	}
	result.Certificates = found
	// Counted from the BEGIN lines, as a block with broken base64 text or no
	// END line is not a PEM block at all to the parser.
	if unread := certificates - len(found); unread > 0 {
		result.Unread = wording.Count(unread, "certificate") + " in it" + damagedText
	}
	return result, nil
}
