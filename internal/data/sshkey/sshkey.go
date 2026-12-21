// Package sshkey describes SSH public keys: those a server shows, and
// those found in files on a machine. Both the SSH scan and the host scan's
// readers use it, so that a key looks the same however it was found.
package sshkey

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"math"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
)

// ParseFile describes the key in an OpenSSH public key file, such as
// /etc/ssh/ssh_host_ed25519_key.pub ("ssh-ed25519 AAAA... comment"). The
// host scan uses it for a server's own host keys. ok is false if the file
// holds no key.
func ParseFile(data []byte) (report sshreport.HostKeyReport, ok bool) {
	key, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		// Go's ssh package does not know the post-quantum key type.
		if composite, _, found := parseCompositeLine(string(data)); found {
			return Describe(composite), true
		}
		return sshreport.HostKeyReport{}, false
	}
	return Describe(key), true
}

// ParseLine is ParseFile for one line of an authorized_keys file, which may
// begin with options. options is the text before the key type, and found says
// whether the line holds a key this package describes. It only reads the keys
// that Go's ssh package does not, so a caller tries that package first.
func ParseLine(line string) (report sshreport.HostKeyReport, options string, found bool) {
	key, options, found := parseCompositeLine(line)
	if !found {
		return sshreport.HostKeyReport{}, "", false
	}
	return Describe(key), options, true
}

// ParseBlob describes a public key in SSH's binary form, as OpenSSH and
// PuTTY private key files keep it in clear beside the private part. ok is
// false if the bytes are not a key.
func ParseBlob(blob []byte) (report sshreport.HostKeyReport, ok bool) {
	key, err := ssh.ParsePublicKey(blob)
	if err != nil {
		if composite, found := parseComposite(blob); found {
			return Describe(composite), true
		}
		return sshreport.HostKeyReport{}, false
	}
	return Describe(key), true
}

// Describe fills in a report for one host key. For an OpenSSH
// certificate it describes the key inside the certificate and adds the
// certificate's details.
func Describe(key ssh.PublicKey) sshreport.HostKeyReport {
	report := sshreport.HostKeyReport{
		KeyType:           key.Type(),
		SHA256Fingerprint: ssh.FingerprintSHA256(key),
		UsedFor:           []string{},
	}

	inner := key
	if certificate, isCertificate := key.(*ssh.Certificate); isCertificate {
		inner = certificate.Key
		report.Certificate = describeCertificate(certificate)
	}
	report.Algorithm, report.Bits, report.Curve = describePublicKey(inner)
	return report
}

// describeCertificate reports the details of an OpenSSH host certificate.
func describeCertificate(certificate *ssh.Certificate) *sshreport.CertificateReport {
	report := &sshreport.CertificateReport{
		KeyID:            certificate.KeyId,
		Serial:           certificate.Serial,
		ValidPrincipals:  certificate.ValidPrincipals,
		ValidAfter:       certificateTime(certificate.ValidAfter),
		ValidBefore:      certificateTime(certificate.ValidBefore),
		SigningKeyType:   certificate.SignatureKey.Type(),
		SigningKeySHA256: ssh.FingerprintSHA256(certificate.SignatureKey),
	}
	if report.ValidPrincipals == nil {
		report.ValidPrincipals = []string{}
	}
	report.SigningKeyAlgorithm, report.SigningKeyBits, report.SigningKeyCurve = describePublicKey(certificate.SignatureKey)
	return report
}

// certificateTime turns an OpenSSH certificate time (seconds since 1970)
// into readable text. The two extreme values mean "no limit".
func certificateTime(seconds uint64) string {
	switch seconds {
	case 0:
		return "no start limit"
	case math.MaxUint64:
		return "no end limit"
	}
	return time.Unix(int64(seconds), 0).UTC().Format(time.RFC3339)
}

// describePublicKey says what kind of key this is and how big it is.
func describePublicKey(key ssh.PublicKey) (algorithm string, bits scalar.Bits, curve string) {
	if key.Type() == MLDSA44Ed25519 {
		return CompositeName, 0, ""
	}
	withCryptoKey, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return key.Type(), 0, ""
	}

	switch k := withCryptoKey.CryptoPublicKey().(type) {
	case *rsa.PublicKey:
		return "RSA", scalar.Bits(k.N.BitLen()), ""
	case *ecdsa.PublicKey:
		params := k.Curve.Params()
		return "ECDSA", scalar.Bits(params.BitSize), params.Name
	case ed25519.PublicKey:
		return "Ed25519", 256, ""
	}
	// Anything else (for example DSA): report the SSH type name.
	return key.Type(), 0, ""
}
