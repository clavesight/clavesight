package certificates

// The machine's other Windows certificate stores, for the inventory of
// certificates (decided with the user, 2026-12-13): every store of the
// machine (HKEY_LOCAL_MACHINE) that no other part of the report reads.
// Personal, WebHosting and Remote Desktop are the machine's own
// certificates (windows.go); Root, AuthRoot and Disallowed are the trust
// stores (package truststore). Users' stores are not read: most keys worth
// a user's protecting are on a smart card or similar.
//
// Stores are in four places: the machine's own, those set by group policy,
// those published in Active Directory (enterprise), and each service's
// (SOFTWARE\Microsoft\Cryptography\Services\<service>\SystemCertificates).

import (
	"crypto/x509"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/truststore"
)

// StoreCertificate is one certificate in one of the machine's other
// stores.
type StoreCertificate struct {
	// Store is the registry key ("HKLM\SOFTWARE\Microsoft\SystemCertificates\CA"),
	// Name what Windows calls it ("Intermediate Certification
	// Authorities", with "(group policy)", "(Active Directory)" or
	// "(service NAME)" for the other places).
	Store string
	Name  string

	Certificate  *x509.Certificate
	FriendlyName string

	// NotRead says why a certificate could not be read (Certificate is
	// then nil): Go refuses a few very old ones that Windows still keeps.
	NotRead string

	// Key says where the private key is (the Key... words), and Provider
	// names the key store's provider, as for the machine's certificates.
	Key      string
	Provider string
}

// readElsewhere are the stores other parts of the report read (lower
// case: Windows does not mind the case, and writes "ROOT" and "Root").
var readElsewhere = map[string]bool{"my": true, "webhosting": true, "remote desktop": true,
	"root": true, "authroot": true, "disallowed": true}

// storeNames are Windows' names for the stores, as "certutil -enumstore"
// gives them, and for group policy's stores of recovery agents.
var storeNames = map[string]string{
	"trust":                        "Enterprise Trust",
	"ca":                           "Intermediate Certification Authorities",
	"trustedpublisher":             "Trusted Publishers",
	"trustedpeople":                "Trusted People",
	"clientauthissuer":             "Client Authentication Issuers",
	"flightroot":                   "Preview Build Roots",
	"testsignroot":                 "Test Roots",
	"request":                      "Certificate Enrollment Requests",
	"smartcardroot":                "Smart Card Trusted Roots",
	"trustedapproot":               "Trusted Packaged App Installation Authorities",
	"trusteddevices":               "Trusted Devices",
	"efs":                          "Encrypting File System recovery agents",
	"fve":                          "BitLocker Drive Encryption recovery agents",
	"fve_nkp":                      "BitLocker Network Unlock",
	"ntauth":                       "NTAuth (CAs trusted for smart card logon)",
	"windows live id token issuer": "Windows Live ID Token Issuer",
}

// storePlaces are where the machine's stores are, and the words added to
// a store's name for each.
var storePlaces = []struct{ key, words string }{
	{systemCertificates, ""},
	{`SOFTWARE\Policies\Microsoft\SystemCertificates`, " (group policy)"},
	{`SOFTWARE\Microsoft\EnterpriseCertificates`, " (Active Directory)"},
}

// servicesKey holds each service's own stores.
const servicesKey = `SOFTWARE\Microsoft\Cryptography\Services`

// ReadOtherStores reads the certificates of the machine's stores that no
// other part of the report reads (see the file's comment). registry is the
// machine's (HKLM).
func ReadOtherStores(registry Registry) (found []StoreCertificate, problems []string) {
	type place struct {
		key, words string
		service    bool // a service's own stores
	}
	places := []place{}
	for _, p := range storePlaces {
		places = append(places, place{p.key, p.words, false})
	}
	services := registry.SubKeys(servicesKey)
	sort.Strings(services)
	for _, service := range services {
		places = append(places, place{servicesKey + `\` + service + `\SystemCertificates`, " (service " + service + ")", true})
	}

	for _, p := range places {
		stores := registry.SubKeys(p.key)
		sort.Strings(stores)
		for _, store := range stores {
			// A service's own Personal store is not read elsewhere; the
			// machine's is.
			serviceOwn := p.service && strings.EqualFold(store, "my")
			if readElsewhere[strings.ToLower(store)] && !serviceOwn {
				continue
			}
			name := storeNames[strings.ToLower(store)]
			if name == "" {
				name = store
			}
			if strings.EqualFold(store, "my") {
				name = "Personal"
			}
			key := p.key + `\` + store
			thumbprints := registry.SubKeys(key + `\Certificates`)
			sort.Strings(thumbprints)
			for _, thumbprint := range thumbprints {
				place := `HKLM\` + key + `\Certificates\` + thumbprint
				certificate, properties, problem := readBlob(registry, key+`\Certificates\`+thumbprint, place)
				if problem != "" {
					// Named by its thumbprint; the place is the row's.
					why := strings.Replace(problem, " in "+place, "", 1)
					found = append(found, StoreCertificate{Store: `HKLM\` + key, Name: name + p.words,
						NotRead: "certificate " + thumbprint + ": " + why})
					continue
				}
				if certificate == nil {
					continue
				}
				entry := StoreCertificate{Store: `HKLM\` + key, Name: name + p.words, Certificate: certificate,
					FriendlyName: truststore.FriendlyName(properties)}
				entry.Key, entry.Provider = keyLocation(properties[truststore.PropKeyProviderInfo])
				found = append(found, entry)
			}
		}
	}
	return found, problems
}

// readBlob reads one certificate's Blob value: the certificate and its
// properties. place names it in a problem. A Blob with no certificate
// gives a problem; no Blob at all gives nothing.
func readBlob(registry Registry, key, place string) (*x509.Certificate, map[int][]byte, string) {
	blob, ok := registry.Binary(key, "Blob")
	if !ok {
		return nil, nil, ""
	}
	properties := truststore.BlobProperties(blob)
	der := properties[truststore.PropCertificate]
	if der == nil {
		return nil, nil, "no certificate in " + place
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, "could not read the certificate in " + place + ": " + err.Error()
	}
	return certificate, properties, ""
}
