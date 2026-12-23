package certinfo

// This file records everything else a certificate says: its extensions,
// all its alternative names, where to check whether it has been revoked,
// and the certificate itself. None of it decides post-quantum readiness,
// but it is part of the cryptography a server uses, and keeping it in the
// results means nobody has to scan again to answer another question
// about the certificate later.

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"
)

// CertificateDetails is the rest of what a certificate says.
type CertificateDetails struct {
	// Version is the X.509 version: 3 for nearly every certificate today.
	Version int `json:"version"`

	// KeyUsage lists what the key may be used for, with RFC 5280's names
	// ("digitalSignature", "keyCertSign" ...); ExtendedKeyUsage the
	// purposes ("serverAuth", "clientAuth" ..., or a number for one
	// without a common name).
	KeyUsage         []string `json:"key_usage"`
	ExtendedKeyUsage []string `json:"extended_key_usage"`

	// BasicConstraints says whether the certificate belongs to a
	// certificate authority, when the certificate says so at all.
	BasicConstraints *BasicConstraints `json:"basic_constraints"`

	// The alternative names other than DNS names (which are listed with
	// the certificate itself).
	IPAddresses    []string `json:"ip_addresses"`
	EmailAddresses []string `json:"email_addresses"`
	URIs           []string `json:"uris"`

	// Where to check the certificate: the OCSP responders and the
	// issuer's certificate (Authority Information Access), and the
	// revocation lists (CRL distribution points).
	OCSPServers            []string `json:"ocsp_servers"`
	IssuingCertificateURLs []string `json:"issuing_certificate_urls"`
	CRLDistributionPoints  []string `json:"crl_distribution_points"`

	// CertificatePolicies are the policy numbers (OIDs) it was issued
	// under, such as 2.23.140.1.2.1 for a domain-validated certificate.
	CertificatePolicies []string `json:"certificate_policies"`

	// SignedCertificateTimestamps are the Certificate Transparency logs'
	// promises embedded in the certificate.
	SignedCertificateTimestamps []SCTReport `json:"signed_certificate_timestamps"`

	// Extensions lists every extension, known or not, in the order the
	// certificate gives them.
	Extensions []ExtensionReport `json:"extensions"`

	// TBSSHA256 is the SHA-256 hash of the certificate without its
	// signature (the "to be signed" part), which is what CycloneDX calls
	// the certificate's fingerprint. The usual fingerprint, of the whole
	// certificate, is the report's sha256_fingerprint.
	TBSSHA256 string `json:"tbs_sha256"`

	// DER is the whole certificate, base64-encoded: paste it between
	// "-----BEGIN CERTIFICATE-----" and "-----END CERTIFICATE-----" lines
	// to get a PEM file any tool can read.
	DER string `json:"der_base64"`
}

// BasicConstraints is the basic constraints extension.
type BasicConstraints struct {
	CA bool `json:"ca"`
	// MaxPathLength is how many more certificate authorities may sit
	// below this one; left out when there is no limit.
	MaxPathLength *int `json:"max_path_length"`
}

// SCTReport is one signed certificate timestamp: which log, and when.
type SCTReport struct {
	LogID     string    `json:"log_id"` // base64, as CT log lists give it
	Timestamp time.Time `json:"timestamp"`
}

// ExtensionReport is one extension: its number, its name if it has a
// common one, and whether a program that does not understand it must
// reject the certificate (critical).
type ExtensionReport struct {
	OID      string `json:"oid"`
	Name     string `json:"name,omitempty"`
	Critical bool   `json:"critical"`
}

// certificateExtensionNames gives the common name of the usual extensions. The names
// of the ten CycloneDX lists by name are the same as CycloneDX's.
var certificateExtensionNames = map[string]string{
	"2.5.29.19":               "basicConstraints",
	"2.5.29.15":               "keyUsage",
	"2.5.29.37":               "extendedKeyUsage",
	"2.5.29.17":               "subjectAlternativeName",
	"2.5.29.35":               "authorityKeyIdentifier",
	"2.5.29.14":               "subjectKeyIdentifier",
	"1.3.6.1.5.5.7.1.1":       "authorityInformationAccess",
	"2.5.29.32":               "certificatePolicies",
	"2.5.29.31":               "crlDistributionPoints",
	"1.3.6.1.4.1.11129.2.4.2": "signedCertificateTimestamp",
	"2.5.29.18":               "issuerAlternativeName",
	"2.5.29.30":               "nameConstraints",
	"2.5.29.36":               "policyConstraints",
	"2.5.29.54":               "inhibitAnyPolicy",
	"2.5.29.46":               "freshestCRL",
	"2.5.29.9":                "subjectDirectoryAttributes",
	"1.3.6.1.5.5.7.1.24":      "tlsFeature", // "must staple"
	"1.3.6.1.4.1.11129.2.4.3": "ctPrecertificatePoison",
	"1.3.6.1.4.1.311.20.2":    "microsoftCertificateTemplateName",
	"1.3.6.1.4.1.311.21.7":    "microsoftCertificateTemplate",
	"1.3.6.1.4.1.311.21.10":   "microsoftApplicationPolicies",
	"2.16.840.1.113730.1.1":   "netscapeCertType",
	"2.16.840.1.113730.1.13":  "netscapeComment",
}

// keyUsageNames are RFC 5280's names for the key usage bits, in order.
var keyUsageNames = []struct {
	bit  x509.KeyUsage
	name string
}{
	{x509.KeyUsageDigitalSignature, "digitalSignature"},
	{x509.KeyUsageContentCommitment, "contentCommitment"},
	{x509.KeyUsageKeyEncipherment, "keyEncipherment"},
	{x509.KeyUsageDataEncipherment, "dataEncipherment"},
	{x509.KeyUsageKeyAgreement, "keyAgreement"},
	{x509.KeyUsageCertSign, "keyCertSign"},
	{x509.KeyUsageCRLSign, "cRLSign"},
	{x509.KeyUsageEncipherOnly, "encipherOnly"},
	{x509.KeyUsageDecipherOnly, "decipherOnly"},
}

// extKeyUsageNames are the usual names of the purposes Go knows.
var extKeyUsageNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny:                            "anyExtendedKeyUsage",
	x509.ExtKeyUsageServerAuth:                     "serverAuth",
	x509.ExtKeyUsageClientAuth:                     "clientAuth",
	x509.ExtKeyUsageCodeSigning:                    "codeSigning",
	x509.ExtKeyUsageEmailProtection:                "emailProtection",
	x509.ExtKeyUsageIPSECEndSystem:                 "ipsecEndSystem",
	x509.ExtKeyUsageIPSECTunnel:                    "ipsecTunnel",
	x509.ExtKeyUsageIPSECUser:                      "ipsecUser",
	x509.ExtKeyUsageTimeStamping:                   "timeStamping",
	x509.ExtKeyUsageOCSPSigning:                    "OCSPSigning",
	x509.ExtKeyUsageMicrosoftServerGatedCrypto:     "msSGC",
	x509.ExtKeyUsageNetscapeServerGatedCrypto:      "nsSGC",
	x509.ExtKeyUsageMicrosoftCommercialCodeSigning: "msCodeCom",
	x509.ExtKeyUsageMicrosoftKernelCodeSigning:     "msCodeKernel",
}

// DescribeDetails records everything else a certificate says (see
// CertificateDetails). Go has already decoded most of it when it read
// the certificate; only the Certificate Transparency timestamps are
// decoded here.
func DescribeDetails(certificate *x509.Certificate) CertificateDetails {
	tbs := sha256.Sum256(certificate.RawTBSCertificate)
	details := CertificateDetails{
		Version:                certificate.Version,
		EmailAddresses:         certificate.EmailAddresses,
		OCSPServers:            certificate.OCSPServer,
		IssuingCertificateURLs: certificate.IssuingCertificateURL,
		CRLDistributionPoints:  certificate.CRLDistributionPoints,
		Extensions:             []ExtensionReport{},
		TBSSHA256:              hex.EncodeToString(tbs[:]),
		DER:                    base64.StdEncoding.EncodeToString(certificate.Raw),
	}

	for _, usage := range keyUsageNames {
		if certificate.KeyUsage&usage.bit != 0 {
			details.KeyUsage = append(details.KeyUsage, usage.name)
		}
	}
	for _, usage := range certificate.ExtKeyUsage {
		name, known := extKeyUsageNames[usage]
		if !known {
			name = fmt.Sprintf("unknown (%d)", usage)
		}
		details.ExtendedKeyUsage = append(details.ExtendedKeyUsage, name)
	}
	for _, oid := range certificate.UnknownExtKeyUsage {
		details.ExtendedKeyUsage = append(details.ExtendedKeyUsage, oid.String())
	}

	if certificate.BasicConstraintsValid {
		constraints := &BasicConstraints{CA: certificate.IsCA}
		// Go gives -1 for "no limit", and 0 with MaxPathLenZero for a
		// limit of zero.
		if certificate.IsCA && (certificate.MaxPathLen > 0 || certificate.MaxPathLenZero) {
			limit := certificate.MaxPathLen
			constraints.MaxPathLength = &limit
		}
		details.BasicConstraints = constraints
	}

	for _, ip := range certificate.IPAddresses {
		details.IPAddresses = append(details.IPAddresses, ip.String())
	}
	for _, uri := range certificate.URIs {
		details.URIs = append(details.URIs, uri.String())
	}
	for _, policy := range certificate.Policies {
		details.CertificatePolicies = append(details.CertificatePolicies, policy.String())
	}

	for _, extension := range certificate.Extensions {
		oid := extension.Id.String()
		details.Extensions = append(details.Extensions, ExtensionReport{
			OID: oid, Name: certificateExtensionNames[oid], Critical: extension.Critical,
		})
		if oid == "1.3.6.1.4.1.11129.2.4.2" {
			details.SignedCertificateTimestamps = parseSCTList(extension.Value)
		}
	}
	return details
}

// lastTimestamp is the end of the year 9999, in milliseconds since 1970.
var lastTimestamp = uint64(time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC).UnixMilli())

// parseSCTList reads the Certificate Transparency timestamps embedded in a
// certificate (RFC 6962, section 3.3). The extension holds an octet
// string, inside which is a list: two bytes giving the list's length, then
// each timestamp as two bytes of length followed by the timestamp itself:
// a version byte, the log's 32-byte ID and 8 bytes of time in
// milliseconds. The rest (extensions, signature) is not needed. A list
// that does not read cleanly gives what was read before the problem. A
// timestamp with an impossible time is left out: a certificate can hold any 64
// bits there, and a year after 9999 cannot be written as JSON.
func parseSCTList(value []byte) []SCTReport {
	var list []byte
	if _, err := asn1.Unmarshal(value, &list); err != nil || len(list) < 2 {
		return nil
	}
	total := int(binary.BigEndian.Uint16(list))
	list = list[2:]
	if total < len(list) {
		list = list[:total]
	}

	reports := []SCTReport{}
	for len(list) >= 2 {
		length := int(binary.BigEndian.Uint16(list))
		if len(list) < 2+length {
			break
		}
		sct := list[2 : 2+length]
		list = list[2+length:]
		if len(sct) < 1+32+8 || sct[0] != 0 { // only version 1 (number 0) is defined
			continue
		}
		milliseconds := binary.BigEndian.Uint64(sct[33:41])
		if milliseconds > lastTimestamp {
			continue
		}
		reports = append(reports, SCTReport{
			LogID:     base64.StdEncoding.EncodeToString(sct[1:33]),
			Timestamp: time.UnixMilli(int64(milliseconds)).UTC(),
		})
	}
	return reports
}
