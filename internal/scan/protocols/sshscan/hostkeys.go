package sshscan

// This file collects the server's host keys.
//
// The KEXINIT message lists host key algorithms, but not the keys
// themselves. The key is only sent during the key exchange, so for each
// host key algorithm we start a real SSH connection using the
// golang.org/x/crypto/ssh library, insisting on that one algorithm. As soon
// as the server shows its key we note it and hang up. We never log in.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"math"
	"net"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"golang.org/x/crypto/ssh"
)

// errGotHostKey is how we stop a connection once we have the host key. It
// is not a real failure.
var errGotHostKey = errors.New("host key received")

// fetchHostKey connects using only the given host key algorithm and returns
// the key the server presents.
func fetchHostKey(address string, algorithm string, timeout time.Duration) (ssh.PublicKey, error) {
	var hostKey ssh.PublicKey

	// Allow every key exchange, cipher and MAC the library has, even
	// weak ones, so that we can reach old servers too. We send nothing
	// secret over this connection.
	supported := ssh.SupportedAlgorithms()
	insecure := ssh.InsecureAlgorithms()

	config := &ssh.ClientConfig{
		User:              "clavesight",
		HostKeyAlgorithms: []string{algorithm},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			hostKey = key
			return errGotHostKey // stop here; see above
		},
		Timeout: timeout,
		Config: ssh.Config{
			KeyExchanges: append(supported.KeyExchanges, insecure.KeyExchanges...),
			Ciphers:      append(supported.Ciphers, insecure.Ciphers...),
			MACs:         append(supported.MACs, insecure.MACs...),
		},
	}

	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}

	// This always returns an error, because our HostKeyCallback stops
	// the connection. What matters is whether we got the key.
	_, _, _, err = ssh.NewClientConn(conn, address, config)
	if hostKey != nil {
		return hostKey, nil
	}
	return nil, err
}

// libraryHostKeyAlgorithms lists the host key algorithms the SSH library
// can use. We cannot fetch keys for any others.
func libraryHostKeyAlgorithms() []string {
	return append(ssh.SupportedAlgorithms().HostKeys, ssh.InsecureAlgorithms().HostKeys...)
}

// describeHostKey fills in a report for one host key. For an OpenSSH
// certificate it describes the key inside the certificate and adds the
// certificate's details.
func describeHostKey(key ssh.PublicKey) sshreport.HostKeyReport {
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
func describePublicKey(key ssh.PublicKey) (algorithm string, bits int, curve string) {
	withCryptoKey, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return key.Type(), 0, ""
	}

	switch k := withCryptoKey.CryptoPublicKey().(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen(), ""
	case *ecdsa.PublicKey:
		params := k.Curve.Params()
		return "ECDSA", params.BitSize, params.Name
	case ed25519.PublicKey:
		return "Ed25519", 256, ""
	}
	// Anything else (for example DSA): report the SSH type name.
	return key.Type(), 0, ""
}
