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
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/certread"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// diskExtensions are the file name endings of certificate files:
// PEM or DER (.pem .crt .cer .cert .der), lists in PKCS #7 (.p7b .p7c) and
// keystores (see keystoreExtensions).
var diskExtensions = map[string]bool{
	".pem": true, ".crt": true, ".cer": true, ".cert": true, ".der": true,
	".p7b": true, ".p7c": true,
}

// keystoreExtensions are those read as keystores: Java's (JKS, JCEKS), PKCS #12
// and Bouncy Castle's (BCFKS). ".truststore" is any of them, holding the
// authorities a program trusts.
var keystoreExtensions = map[string]bool{
	".p12": true, ".pfx": true, ".jks": true, ".keystore": true, ".jceks": true, ".truststore": true, ".bcfks": true,
}

// MayBeCertificateFile says, by its name, whether a file may hold
// certificates.
func MayBeCertificateFile(path string) bool {
	return diskExtensions[strings.ToLower(filepath.Ext(path))] || IsKeystore(path)
}

// IsKeystore says, by its name, whether a file is a keystore.
func IsKeystore(path string) bool {
	return keystoreExtensions[strings.ToLower(filepath.Ext(path))]
}

// MaxCertificatesInFile is the most certificates a file may hold and still
// be listed: more makes it a CA bundle, a list of trusted CAs.
const MaxCertificatesInFile = 20

// DiskFile is what a certificate file holds.
type DiskFile struct {
	// Format is "PEM", "DER", "PKCS #7", "PKCS #12", "JKS", "JCEKS" or "BCFKS".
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
		if result, is := readPKCS7(data); is {
			return result, nil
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

// readPKCS7 reads a PKCS #7 list of certificates. is says whether the data is
// one that holds, or should hold, a certificate: a signed message without any
// is not.
func readPKCS7(der []byte) (result DiskFile, is bool) {
	found, bad, err := certread.ReadPKCS7(der)
	if errors.Is(err, certread.ErrNotPKCS7) || err == nil && len(found)+bad == 0 {
		return DiskFile{}, false
	}
	result = DiskFile{Format: "PKCS #7"}
	switch {
	case err != nil:
		result.Unread = plainReason(err)
	case len(found) > MaxCertificatesInFile:
		result.Bundle = true
	default:
		result.Certificates = found
		if bad > 0 {
			result.Unread = unreadInFile(bad)
		}
	}
	return result, true
}

// unreadInFile says how many certificates in a file could not be read.
func unreadInFile(count int) string {
	return wording.Count(count, "certificate") + " in it" + damagedText
}

// pkcs7Labels are the names a PKCS #7 list has in a PEM file.
var pkcs7Labels = []string{"PKCS7", "PKCS #7 SIGNED DATA", "CMS"}

// ReadPEMText reads certificates already taken from a file as PEM text.
func ReadPEMText(text string) (DiskFile, error) {
	return readPEMFile(bufio.NewReader(strings.NewReader(text)))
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
	if certificates == 0 {
		block, _ := pem.Decode(kept.Bytes())
		if block != nil && slices.Contains(pkcs7Labels, block.Type) {
			if list, is := readPKCS7(block.Bytes); is {
				list.PrivateKeys = result.PrivateKeys
				return list, nil
			}
		}
		return DiskFile{}, ErrNotCertificateFile
	}
	found, _ := certread.ParseCertificates(kept.Bytes())
	result.Certificates = found
	// Counted from the BEGIN lines, as a block with broken base64 text or no
	// END line is not a PEM block at all to the parser.
	if unread := certificates - len(found); unread > 0 {
		result.Unread = unreadInFile(unread)
	}
	return result, nil
}
