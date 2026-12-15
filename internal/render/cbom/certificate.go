package cbom

// This file turns a certificate's details (certinfo.CertificateDetails:
// its extensions, all its names, where to check it, the certificate
// itself) into CycloneDX 1.7's certificate fields.
//
// CycloneDX 1.7 lists extensions in one of two forms: the ten it names
// ("basicConstraints", "keyUsage" and so on), each with its value as
// text, and any other as a "custom" extension with a name and a value.
// The values are written as OpenSSL writes them ("CA:TRUE, pathlen:0",
// "DNS:example.com, IP:192.0.2.1"), which most readers know.

import (
	"fmt"
	"strings"

	"github.com/clavesight/clavesight/internal/judge/certinfo"
)

// CertificateExtension is one extension of a certificate. Exactly one of
// the two pairs is filled in: the common name and value for the ten
// extensions CycloneDX names, the custom name and value for the rest.
type CertificateExtension struct {
	CommonExtensionName  string `json:"commonExtensionName,omitempty"`
	CommonExtensionValue string `json:"commonExtensionValue,omitempty"`
	CustomExtensionName  string `json:"customExtensionName,omitempty"`
	CustomExtensionValue string `json:"customExtensionValue,omitempty"`
}

// commonExtensions are the extensions CycloneDX 1.7 names.
var commonExtensions = map[string]bool{
	"basicConstraints": true, "keyUsage": true, "extendedKeyUsage": true,
	"subjectAlternativeName": true, "authorityKeyIdentifier": true,
	"subjectKeyIdentifier": true, "authorityInformationAccess": true,
	"certificatePolicies": true, "crlDistributionPoints": true,
	"signedCertificateTimestamp": true,
}

// certificateExtensions lists a certificate's extensions, in its own
// order, in CycloneDX's form. dnsNames are the certificate's DNS names
// (kept with the certificate, not in its details); subjectKeyID and
// authorityKeyID are its key identifiers in hex.
func certificateExtensions(details *certinfo.CertificateDetails, dnsNames []string, subjectKeyID, authorityKeyID string) []CertificateExtension {
	extensions := []CertificateExtension{}
	for _, extension := range details.Extensions {
		if !commonExtensions[extension.Name] {
			name := extension.OID
			if extension.Name != "" {
				name = extension.Name + " (" + extension.OID + ")"
			}
			value := "not decoded: the whole certificate is in the clavesight:certificate-der-base64 property"
			if extension.Critical {
				value = "critical; " + value
			}
			extensions = append(extensions, CertificateExtension{CustomExtensionName: name, CustomExtensionValue: value})
			continue
		}

		value := extensionValue(extension.Name, details, dnsNames, subjectKeyID, authorityKeyID)
		if value == "" {
			value = "(empty)" // CycloneDX requires a value
		}
		if extension.Critical {
			value = "critical; " + value
		}
		extensions = append(extensions, CertificateExtension{CommonExtensionName: extension.Name, CommonExtensionValue: value})
	}
	return extensions
}

// extensionValue writes the value of one of the extensions CycloneDX
// names, as text.
func extensionValue(name string, details *certinfo.CertificateDetails, dnsNames []string, subjectKeyID, authorityKeyID string) string {
	switch name {
	case "basicConstraints":
		c := details.BasicConstraints
		if c == nil || !c.CA {
			return "CA:FALSE"
		}
		if c.MaxPathLength != nil {
			return fmt.Sprintf("CA:TRUE, pathlen:%d", *c.MaxPathLength)
		}
		return "CA:TRUE"
	case "keyUsage":
		return strings.Join(details.KeyUsage, ", ")
	case "extendedKeyUsage":
		return strings.Join(details.ExtendedKeyUsage, ", ")
	case "subjectAlternativeName":
		names := []string{}
		for _, n := range dnsNames {
			names = append(names, "DNS:"+n)
		}
		for _, n := range details.IPAddresses {
			names = append(names, "IP:"+n)
		}
		for _, n := range details.EmailAddresses {
			names = append(names, "email:"+n)
		}
		for _, n := range details.URIs {
			names = append(names, "URI:"+n)
		}
		return strings.Join(names, ", ")
	case "authorityKeyIdentifier":
		return authorityKeyID
	case "subjectKeyIdentifier":
		return subjectKeyID
	case "authorityInformationAccess":
		places := []string{}
		for _, url := range details.OCSPServers {
			places = append(places, "OCSP - URI:"+url)
		}
		for _, url := range details.IssuingCertificateURLs {
			places = append(places, "CA Issuers - URI:"+url)
		}
		return strings.Join(places, ", ")
	case "certificatePolicies":
		return strings.Join(details.CertificatePolicies, ", ")
	case "crlDistributionPoints":
		places := []string{}
		for _, url := range details.CRLDistributionPoints {
			places = append(places, "URI:"+url)
		}
		return strings.Join(places, ", ")
	case "signedCertificateTimestamp":
		timestamps := []string{}
		for _, sct := range details.SignedCertificateTimestamps {
			timestamps = append(timestamps, "log "+sct.LogID+" at "+formatTime(sct.Timestamp))
		}
		return strings.Join(timestamps, ", ")
	}
	return ""
}
