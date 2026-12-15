package certificates

// Certificate files found by the disk search, for an inventory of the
// certificates on disk beyond those the machine presents (decided with the
// user, 2026-12-13). This file reads one such file; package hostscan
// decides which to leave out and builds the report.

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/truststore"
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
		store, err := truststore.ReadKeystore(data)
		switch {
		case errors.Is(err, truststore.ErrEncrypted):
			return DiskFile{Format: store.Format, Encrypted: true, PrivateKeys: store.PrivateKeys}, nil
		case len(store.Certificates) == 0:
			return DiskFile{}, ErrNotCertificateFile
		}
		return DiskFile{Format: store.Format, Certificates: store.Certificates, PrivateKeys: store.PrivateKeys,
			Bundle: len(store.Certificates) > MaxCertificatesInFile}, nil
	}

	file, err := os.Open(path)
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
		certificates, _ := truststore.ParseCertificates(data)
		if len(certificates) == 0 {
			return DiskFile{}, ErrNotCertificateFile
		}
		return DiskFile{Format: "DER", Certificates: certificates}, nil
	}
	return readPEMFile(reader)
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
	found, _ := truststore.ParseCertificates(kept.Bytes())
	if len(found) == 0 {
		return DiskFile{}, ErrNotCertificateFile
	}
	result.Certificates = found
	return result, nil
}
