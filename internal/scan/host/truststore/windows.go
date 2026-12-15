package truststore

// Windows' trust stores. Windows keeps the machine's
// certificate stores in the registry, under HKEY_LOCAL_MACHINE; each
// certificate is one key, named by its SHA-1 thumbprint, holding a
// "Blob" value. The Blob is a list of properties, each
//
//	property ID (4 bytes, little-endian)
//	reserved    (4 bytes, always 1)
//	length      (4 bytes, little-endian)
//	data        (length bytes)
//
// Property 32 is the certificate itself (DER); the others are what
// Windows or Microsoft's root program added: a friendly name, the uses
// the root is trusted for, and dates from which Microsoft no longer
// trusts it (see blobProperty and describeLimits).
//
// Several stores together make the machine's "Trusted Root
// Certification Authorities" (windowsStores). Roots in ROOT that are not
// in Microsoft's root program list are marked "added locally"; those from
// group policy and Active Directory are marked as such. Only the machine's
// stores are read, not each user's own.
//
// This file works only from registry values through the Registry
// interface, so it is tested with captured values on any system;
// system_windows.go reads the real registry.

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// Registry reads HKEY_LOCAL_MACHINE.
type Registry interface {
	// SubKeys lists the keys directly under a key.
	SubKeys(key string) []string
	// Binary reads a REG_BINARY value.
	Binary(key, name string) (value []byte, found bool)
}

// Sources of a root: from the system's (or Microsoft's) list, added
// locally by an administrator, or, on Windows, set by group policy or
// Active Directory.
const (
	SourceDistribution    = hostreport.SourceDistribution
	SourceAddedLocally    = hostreport.SourceAddedLocally
	SourceGroupPolicy     = hostreport.SourceGroupPolicy
	SourceActiveDirectory = hostreport.SourceActiveDirectory
)

// windowsStore is one registry store of trusted roots.
type windowsStore struct {
	key    string // under HKEY_LOCAL_MACHINE; certificates are in its Certificates subkey
	source string // the source of every root in it; "" means "work it out" (ROOT)
	note   string
}

const systemCertificates = `SOFTWARE\Microsoft\SystemCertificates`

var windowsStores = []windowsStore{
	{key: systemCertificates + `\ROOT`,
		note: "Windows: the machine's own trusted roots (Windows' built-in ones, and any an administrator or program added)"},
	{key: systemCertificates + `\AuthRoot`, source: SourceDistribution,
		note: "Windows: Microsoft's root program (Third-Party Root Certification Authorities); Windows fetches each root from Windows Update the first time it is needed, so this holds only those used so far"},
	{key: `SOFTWARE\Policies\Microsoft\SystemCertificates\Root`, source: SourceGroupPolicy,
		note: "Windows: roots set by group policy"},
	{key: `SOFTWARE\Microsoft\EnterpriseCertificates\Root`, source: SourceActiveDirectory,
		note: "Windows: roots published in Active Directory (enterprise trust)"},
}

// windowsRefused are the stores of certificates refused on purpose.
var windowsRefused = []windowsStore{
	{key: systemCertificates + `\Disallowed`, note: "Microsoft's distrusted certificates fetched so far, and any an administrator added"},
	{key: `SOFTWARE\Policies\Microsoft\SystemCertificates\Disallowed`, note: "set by group policy"},
	{key: `SOFTWARE\Microsoft\EnterpriseCertificates\Disallowed`, note: "published in Active Directory"},
}

// autoUpdateKey holds Microsoft's own lists, as last downloaded:
// EncodedCtl (every root in the root program) and
// DisallowedCertEncodedCtl (every certificate Microsoft distrusts).
const autoUpdateKey = systemCertificates + `\AuthRoot\AutoUpdate`

// Windows' extra facts about one certificate in a store.
type WindowsDetails struct {
	Source       string   // SourceDistribution, SourceAddedLocally, SourceGroupPolicy or SourceActiveDirectory
	FriendlyName string   // the name Windows shows
	TrustedFor   []string // the uses it is trusted for; empty: every use the certificate allows
	Limits       []string // Microsoft's limits on trusting it
}

// Blob property IDs (wincrypt.h).
const (
	propEnhancedKeyUsage    = 9   // CERT_ENHKEY_USAGE_PROP_ID: uses it is trusted for
	propFriendlyName        = 11  // CERT_FRIENDLY_NAME_PROP_ID
	propCertificate         = 32  // the certificate (DER)
	propDisallowedTime      = 104 // CERT_DISALLOWED_FILETIME_PROP_ID
	propDisallowedUsage     = 122 // CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID
	propNotBeforeTime       = 126 // CERT_NOT_BEFORE_FILETIME_PROP_ID
	propNotBeforeUsage      = 127 // CERT_NOT_BEFORE_ENHKEY_USAGE_PROP_ID
	microsoftPropertyPrefix = "1.3.6.1.4.1.311.10.11."
)

// ReadWindows reads the machine's Windows trust stores.
func ReadWindows(registry Registry) *Result {
	result := &Result{AddedLocally: map[string]string{}}

	// Microsoft's root program list, to tell its roots in ROOT from
	// those added locally.
	var programRoots map[string]bool
	if encoded, found := registry.Binary(autoUpdateKey, "EncodedCtl"); found {
		roots, err := ctlSubjects(encoded)
		if err != nil {
			result.Problems = append(result.Problems, "could not read Microsoft's root program list ("+autoUpdateKey+`\EncodedCtl): `+err.Error())
		} else {
			programRoots = roots
			result.Notes = append(result.Notes, fmt.Sprintf(
				"Microsoft's root program list on this machine (%s, not checked for Microsoft's signature) holds %d roots; Windows fetches each one when first needed.",
				`HKLM\`+autoUpdateKey+`\EncodedCtl`, len(roots)))
		}
	}
	if programRoots == nil {
		result.Notes = append(result.Notes, "Microsoft's root program list could not be read, so no root in the machine's ROOT store is marked \"added locally\".")
	}

	for _, store := range windowsStores {
		path := `HKLM\` + store.key
		entry := Store{Kind: KindSystem, Path: path, Note: store.note, Windows: map[string]WindowsDetails{}}
		for _, read := range readWindowsStore(registry, store.key, result) {
			fingerprint := Fingerprint(read.certificate)
			details := read.details
			details.Source = store.source
			if details.Source == "" { // ROOT: Microsoft's, or added locally?
				details.Source = SourceDistribution
				if programRoots != nil && !programRoots[sha1Hex(read.certificate)] {
					details.Source = SourceAddedLocally
					result.AddedLocally[fingerprint] = path
				}
			}
			entry.Certificates = append(entry.Certificates, read.certificate)
			entry.Windows[fingerprint] = details
		}
		if len(entry.Certificates) > 0 {
			result.Stores = append(result.Stores, entry) // never merged: each store is its own list
		}
	}

	for _, store := range windowsRefused {
		if count := len(registry.SubKeys(store.key + `\Certificates`)); count > 0 {
			result.Refused = append(result.Refused, Refused{Path: `HKLM\` + store.key, Count: count, Note: store.note})
		}
	}
	if encoded, found := registry.Binary(autoUpdateKey, "DisallowedCertEncodedCtl"); found {
		if distrusted, err := ctlSubjects(encoded); err == nil {
			result.Refused = append(result.Refused, Refused{Path: `HKLM\` + autoUpdateKey + `\DisallowedCertEncodedCtl`,
				Count: len(distrusted), Note: "Microsoft's list of distrusted certificates, as last downloaded"})
		}
	}
	return result
}

// readCertificate is one certificate read from a store.
type readCertificate struct {
	certificate *x509.Certificate
	details     WindowsDetails
}

// readWindowsStore reads every certificate in one store.
func readWindowsStore(registry Registry, key string, result *Result) []readCertificate {
	found := []readCertificate{}
	for _, thumbprint := range registry.SubKeys(key + `\Certificates`) {
		blob, ok := registry.Binary(key+`\Certificates\`+thumbprint, "Blob")
		if !ok {
			continue
		}
		properties := blobProperties(blob)
		certificate, err := x509.ParseCertificate(properties[propCertificate])
		if err != nil {
			result.Problems = append(result.Problems, `could not read the certificate in HKLM\`+key+`\Certificates\`+thumbprint+": "+errorText(err, properties))
			continue
		}
		found = append(found, readCertificate{certificate, describeProperties(properties)})
	}
	return found
}

// errorText explains why a certificate could not be read.
func errorText(err error, properties map[int][]byte) string {
	if properties[propCertificate] == nil {
		return "no certificate in its Blob value"
	}
	return err.Error()
}

// blobProperties splits a Blob value into its properties.
func blobProperties(blob []byte) map[int][]byte {
	properties := map[int][]byte{}
	for len(blob) >= 12 {
		id := binary.LittleEndian.Uint32(blob[0:4])
		length := binary.LittleEndian.Uint32(blob[8:12])
		if uint64(length) > uint64(len(blob)-12) {
			break // damaged: keep what was read
		}
		properties[int(id)] = blob[12 : 12+length]
		blob = blob[12+length:]
	}
	return properties
}

// describeProperties turns the properties Windows and Microsoft added
// into words.
func describeProperties(properties map[int][]byte) WindowsDetails {
	details := WindowsDetails{TrustedFor: usages(properties[propEnhancedKeyUsage])}
	if name := properties[propFriendlyName]; len(name) >= 2 {
		units := make([]uint16, len(name)/2)
		for i := range units {
			units[i] = binary.LittleEndian.Uint16(name[2*i:])
		}
		details.FriendlyName = strings.TrimRight(string(utf16.Decode(units)), "\x00")
	}
	details.Limits = describeLimits(properties)
	return details
}

// describeLimits explains Microsoft's limits on a root. Microsoft's root
// program stops trusting a root in two ways: "disallowed" from a date
// (properties 104 and 122: from that date the root is not trusted for
// those uses at all), and "not before" (properties 126 and 127:
// certificates it issued after that date are not trusted for those
// uses, while older ones still are).
func describeLimits(properties map[int][]byte) []string {
	limits := []string{}
	uses := func(property int) string {
		if list := usages(properties[property]); len(list) > 0 {
			return strings.Join(list, ", ")
		}
		return "any use"
	}
	if date, ok := fileTime(properties[propDisallowedTime]); ok {
		limits = append(limits, "not trusted for "+uses(propDisallowedUsage)+" since "+date)
	}
	if date, ok := fileTime(properties[propNotBeforeTime]); ok {
		limits = append(limits, "not trusted for "+uses(propNotBeforeUsage)+" in certificates issued after "+date)
	}
	return limits
}

// fileTime reads a Windows FILETIME (100-nanosecond steps since 1601) as
// a date.
func fileTime(data []byte) (string, bool) {
	if len(data) != 8 {
		return "", false
	}
	steps := binary.LittleEndian.Uint64(data)
	seconds := int64(steps/10_000_000) - 11_644_473_600 // 1601 to 1970
	return time.Unix(seconds, 0).UTC().Format("2006-01-02"), true
}

// usageNames names the common extended key usages.
var usageNames = map[string]string{
	"1.3.6.1.5.5.7.3.1":       "server authentication",
	"1.3.6.1.5.5.7.3.2":       "client authentication",
	"1.3.6.1.5.5.7.3.3":       "code signing",
	"1.3.6.1.5.5.7.3.4":       "email protection",
	"1.3.6.1.5.5.7.3.8":       "time stamping",
	"1.3.6.1.5.5.7.3.9":       "OCSP signing",
	"1.3.6.1.4.1.311.10.3.4":  "encrypting file system",
	"1.3.6.1.4.1.311.10.3.12": "document signing",
	"1.3.6.1.4.1.311.20.2.2":  "smart card logon",
}

// usages reads a list of usages (a DER SEQUENCE OF OBJECT IDENTIFIER),
// naming the common ones and giving the others as numbers.
func usages(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	var oids []asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(data, &oids); err != nil {
		return nil
	}
	names := []string{}
	for _, oid := range oids {
		switch name, known := usageNames[oid.String()]; {
		case known:
			names = append(names, name)
		case strings.HasPrefix(oid.String(), "1.3.6.1.4.1.311."):
			names = append(names, "Microsoft use "+oid.String()) // not documented
		default:
			names = append(names, oid.String())
		}
	}
	return names
}

// ctlSubjects reads a certificate trust list (CTL), as Microsoft
// publishes its root program in, and returns the SHA-1 thumbprints (upper
// case hex) it lists. The CTL is a signed (PKCS #7) message:
//
//	ContentInfo { signedData, [0] SignedData {
//	  version, digestAlgorithms,
//	  encapContentInfo { szOID_CTL, [0] CTL {
//	    subjectUsage, [listIdentifier], [sequenceNumber], thisUpdate,
//	    [nextUpdate], subjectAlgorithm,
//	    trustedSubjects SEQUENCE OF { thumbprint OCTET STRING, attributes SET },
//	    ... } }, ... } }
//
// The signature is not checked: this only reads the list.
func ctlSubjects(der []byte) (map[string]bool, error) {
	top, err := children(der, 1)
	if err != nil {
		return nil, fmt.Errorf("not a signed message: %v", err)
	}
	contentInfo, err := children(top[0].Bytes, 2)
	if err != nil {
		return nil, fmt.Errorf("not a signed message: %v", err)
	}
	signedData, err := children(contentInfo[1].Bytes, 1) // inside [0]
	if err != nil {
		return nil, err
	}
	fields, err := children(signedData[0].Bytes, 3)
	if err != nil {
		return nil, err
	}
	encapsulated, err := children(fields[2].Bytes, 2)
	if err != nil {
		return nil, err
	}
	ctl, err := children(encapsulated[1].Bytes, 1) // inside [0]
	if err != nil {
		return nil, err
	}
	ctlFields, err := children(ctl[0].Bytes, 1)
	if err != nil {
		return nil, err
	}

	// trustedSubjects is the field that is a list of SEQUENCEs, each
	// starting with an OCTET STRING.
	for _, field := range ctlFields {
		if field.Tag != asn1.TagSequence {
			continue
		}
		subjects, err := children(field.Bytes, 1)
		if err != nil || subjects[0].Tag != asn1.TagSequence {
			continue
		}
		first, err := children(subjects[0].Bytes, 1)
		if err != nil || first[0].Tag != asn1.TagOctetString {
			continue
		}
		thumbprints := map[string]bool{}
		for _, subject := range subjects {
			parts, err := children(subject.Bytes, 1)
			if err == nil && parts[0].Tag == asn1.TagOctetString {
				thumbprints[strings.ToUpper(hex.EncodeToString(parts[0].Bytes))] = true
			}
		}
		return thumbprints, nil
	}
	return nil, fmt.Errorf("no list of certificates found")
}

// children reads the elements inside a DER structure's contents, and
// fails if there are fewer than least.
func children(contents []byte, least int) ([]asn1.RawValue, error) {
	list := []asn1.RawValue{}
	for len(contents) > 0 {
		var value asn1.RawValue
		rest, err := asn1.Unmarshal(contents, &value)
		if err != nil {
			return nil, err
		}
		list = append(list, value)
		contents = rest
	}
	if len(list) < least {
		return nil, fmt.Errorf("expected at least %d elements, found %d", least, len(list))
	}
	return list, nil
}

// sha1Hex is a certificate's SHA-1 thumbprint in upper-case hex, as
// Windows names it.
func sha1Hex(certificate *x509.Certificate) string {
	sum := sha1.Sum(certificate.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
