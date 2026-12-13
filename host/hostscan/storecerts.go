package hostscan

// Certificates in the machine's other Windows certificate stores, for the
// inventory (decided with the user, 2026-12-13): every store of the
// machine that no other part of the report reads, such as Intermediate
// Certification Authorities, Trusted Publishers, Trusted People, the
// enrollment requests, group policy's EFS and BitLocker recovery agents,
// and services' own stores (package certificates, stores.go). Users'
// stores are not read. Like the certificate files (diskcerts.go), they do
// not change the machine's Certificates answer.

import (
	"runtime"
	"time"

	"github.com/clavesight/clavesight/host/certificates"
	"github.com/clavesight/clavesight/host/truststore"
)

// StoreLeftOut counts the store certificates left out for one reason.
type StoreLeftOut struct {
	Reason       string `json:"reason"`
	Certificates int    `json:"certificates"`
}

// collectStoreCertificates reads the machine's other certificate stores
// (Windows only), leaving out what the report already lists: copies of
// certificates in the trust stores, and the machine's own certificates.
func collectStoreCertificates(report *Report, trusted *truststore.Result, now time.Time) {
	if runtime.GOOS != "windows" {
		return
	}
	found, problems := certificates.ReadOtherSystemStores()
	addStoreCertificates(report, found, trusted, now)
	report.Problems = append(report.Problems, problems...)
}

// addStoreCertificates turns what was read into report entries.
func addStoreCertificates(report *Report, found []certificates.StoreCertificate, trusted *truststore.Result, now time.Time) {
	known := knownCertificates(report, trusted)
	left := map[string]int{}
	for _, s := range found {
		if s.NotRead != "" {
			report.StoreCertificates = append(report.StoreCertificates, CertificateFile{
				Path: s.Store, Owner: "machine", Format: "Windows certificate store", Store: s.Name, NotRead: s.NotRead})
			continue
		}
		if why := known[truststore.Fingerprint(s.Certificate)]; why != "" {
			left[why]++
			continue
		}
		keyText := ""
		if s.Key != certificates.KeyNone {
			keyText = s.Key
			if s.Provider != "" {
				keyText += " (" + s.Provider + ")"
			}
		}
		entry := certificateFileFrom(s.Store, "machine", "Windows certificate store", s.Certificate, keyText, now)
		entry.Store = s.Name
		entry.FriendlyName = s.FriendlyName
		report.StoreCertificates = append(report.StoreCertificates, entry)
	}
	for _, reason := range []string{leftTrusted, leftMachine, leftRefused} {
		if left[reason] > 0 {
			report.StoreCertificatesLeftOut = append(report.StoreCertificatesLeftOut, StoreLeftOut{Reason: reason, Certificates: left[reason]})
		}
	}
}

// knownCertificates gives the certificates the report lists elsewhere, by
// SHA-256 fingerprint, each with why it is left out of the inventory.
func knownCertificates(report *Report, trusted *truststore.Result) map[string]string {
	known := map[string]string{}
	if trusted != nil {
		// Refused CAs first, so that a CA both refused and still in a
		// trust store is counted with the trust store.
		for fingerprint := range trusted.RefusedCAs {
			known[fingerprint] = leftRefused
		}
		for _, store := range trusted.Stores {
			for _, c := range store.Certificates {
				known[truststore.Fingerprint(c)] = leftTrusted
			}
		}
	}
	for _, c := range report.Certificates {
		known[c.SHA256Fingerprint] = leftMachine
	}
	return known
}
