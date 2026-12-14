package hostscan

// Trust stores: the certificate authorities (CAs) the machine's TLS
// libraries (or, on Windows, the system) trust. The files
// are read by package truststore; this file turns them into the report's
// entries.
//
// Decisions (agreed with the user):
//
//   - Only roots are reported: a store's intermediates and other
//     certificates that are not self-signed are left out (and counted).
//     Intermediates only matter when a server sends them, and the network
//     scan reports those.
//   - Expired roots are left out (and counted): no library accepts them.
//   - A root's own signature is never classified: nothing relies on it.
//     Its key is classified with the policy's "certificate-authority-root"
//     rules, as a root in a server's chain is.
//   - The JSON lists every root; the text report and the CBOM only those
//     that need attention (or were added locally), as the full lists are
//     long and mostly the same everywhere.

import (
	"encoding/hex"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/clavesight/clavesight/certinfo"
	"github.com/clavesight/clavesight/host/containers"
	"github.com/clavesight/clavesight/host/libfiles"
	"github.com/clavesight/clavesight/host/truststore"
)

// TrustStoreSystem is the Kind of the system's own trust store, for the
// reports.
const TrustStoreSystem = truststore.KindSystem

// TrustStore is one list of trusted CAs.
type TrustStore struct {
	// Kind is "system" (the system's own store, or on Windows one of the
	// registry stores), "OpenSSL CA file" (an OpenSSL's
	// OPENSSLDIR/cert.pem), "OpenSSL CA folder" (its certs/ folder of
	// hash-named files), "Java cacerts" or "Java jssecacerts" (a Java
	// installation's own list, lib/security/cacerts, or jssecacerts,
	// which Java uses instead when it exists), or "application CA bundle"
	// (a list that a program or package carries, such as Python's certifi,
	// found by the disk search).
	Kind string `json:"kind"`
	Path string `json:"path"`

	// AlsoAt lists other files or folders holding exactly the same
	// certificates (links, or an OpenSSL's cert.pem that is the system
	// store), which are not listed again.
	AlsoAt []string `json:"also_at"`

	// Links are the names in AlsoAt that are symbolic links to this
	// store's file or folder; the rest of AlsoAt are separate copies of
	// the same certificates.
	Links []string `json:"links,omitempty"`

	// UsedBy lists the OpenSSL libraries for which this is the default
	// CA file or folder, and the Java installations whose trust store it
	// is. (Other libraries, such as GnuTLS, are built to use the system
	// store; see Note.)
	UsedBy []string `json:"used_by"`

	Note string `json:"note,omitempty"`

	// Roots are the root CAs trusted, in the store's order.
	Roots []TrustedRoot `json:"roots"`

	// AddedLocally counts the roots an administrator added (see
	// TrustedRoot.Source). ExpiredLeftOut and NotSelfSignedLeftOut count
	// the certificates left out of Roots.
	AddedLocally         int `json:"added_locally"`
	ExpiredLeftOut       int `json:"expired_left_out"`
	NotSelfSignedLeftOut int `json:"not_self_signed_left_out"`

	// NotInSystemStore counts the roots this store trusts that the
	// system store does not: programs using it trust a different list
	// from the rest of the system, and an old copy can still trust roots
	// the system has since dropped. Only for Java lists and CA bundles,
	// and not on Windows, whose AuthRoot holds only the roots fetched so
	// far. Which roots they are is in Roots, marked NotInSystemStore.
	NotInSystemStore int `json:"not_in_system_store,omitempty"`

	// MissingAddedLocally lists the CAs added locally that this Java
	// store does not have (Temurin and other builds ship their own
	// cacerts), so Java programs using it do not trust them, unless they
	// are imported with keytool or the program names another trust
	// store.
	MissingAddedLocally []MissingRoot `json:"missing_added_locally,omitempty"`
}

// MissingRoot is a CA added locally that a Java trust store lacks.
type MissingRoot struct {
	Subject           string `json:"subject"`
	SHA256Fingerprint string `json:"sha256_fingerprint"`
	AddedIn           string `json:"added_in"` // the file it was added from
}

// TrustedRoot is one root CA in a trust store.
type TrustedRoot struct {
	Subject           string    `json:"subject"`
	SHA256Fingerprint string    `json:"sha256_fingerprint"`
	SubjectKeyID      string    `json:"subject_key_id,omitempty"` // hex; links it to the certificates it issued
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`

	// SignatureAlgorithm is shown for information only: a root signs
	// itself, and nothing relies on that signature.
	SignatureAlgorithm string `json:"signature_algorithm"`

	// PublicKey is the root's key, classified with the policy's
	// "certificate-authority-root" rules.
	PublicKey certinfo.PublicKeyReport `json:"public_key"`

	// NotACA is true for a self-signed certificate that is not a CA
	// certificate, such as a server's own "snakeoil" certificate that
	// Debian keeps in /etc/ssl/certs (and so in OpenSSL's CA folder). It
	// is trusted only as itself.
	NotACA bool `json:"not_a_ca,omitempty"`

	// NotInSystemStore: the system store does not trust this root (set
	// for Java lists and CA bundles only; see TrustStore.NotInSystemStore).
	NotInSystemStore bool `json:"not_in_system_store,omitempty"`

	// Source is "distribution" (from the system's, or Microsoft's, list
	// of CAs), "added locally", or on Windows "group policy" or "Active
	// Directory"; AddedFrom is the file (or registry store) it was added
	// from.
	Source    string `json:"source"`
	AddedFrom string `json:"added_from,omitempty"`

	// Windows only: the name Windows shows, the uses the root is trusted
	// for (none listed: every use its certificate allows), and Microsoft's
	// limits on trusting it, such as "not trusted for server
	// authentication in certificates issued after 2021-02-01".
	FriendlyName string   `json:"friendly_name,omitempty"`
	TrustedFor   []string `json:"trusted_for,omitempty"`
	Limits       []string `json:"limits,omitempty"`

	// SerialNumber (hexadecimal) and Details (everything else the
	// certificate says, the whole certificate included; see
	// certinfo.CertificateDetails) are kept only for roots that are not in
	// the distribution's (or Microsoft's) list, private CAs, and for
	// certificates that are not CA certificates at all (NotACA: a server's
	// own certificate kept among the roots): neither can be looked up
	// anywhere else. A listed root is public and its fingerprint names it
	// exactly, so keeping hundreds of them in every result would add
	// nothing.
	SerialNumber string                       `json:"serial_number,omitempty"`
	Details      *certinfo.CertificateDetails `json:"details,omitempty"`
}

// RefusedCAs is a list of CAs the administrator (or distribution) has
// refused on purpose, and how many certificates it holds.
type RefusedCAs struct {
	Path  string `json:"path"`
	Count int    `json:"count"`
	Note  string `json:"note,omitempty"`
}

// Sources of a root (see truststore.SourceDistribution and the others).
const (
	SourceDistribution    = truststore.SourceDistribution
	SourceAddedLocally    = truststore.SourceAddedLocally
	SourceGroupPolicy     = truststore.SourceGroupPolicy
	SourceActiveDirectory = truststore.SourceActiveDirectory
)

// collectTrustStores reads the trust stores: on Windows the registry's,
// elsewhere the files of the system's store and of each OpenSSL. It returns
// what it read, for finding the issuers of the machine's own certificates.
func collectTrustStores(report *Report, found *collection, root string, libraries []libfiles.Found, now time.Time) *truststore.Result {
	var read *truststore.Result
	var folders []string
	var users map[string][]string
	if runtime.GOOS == "windows" {
		read = truststore.ReadSystemWindows()
		report.Notes = append(report.Notes, "Only the machine's certificate stores are read, not each user's own (a user can add roots that only their programs trust).")
	} else {
		folders, users = openSSLFolders(libraries)
		read = truststore.Read(root, folders)
	}

	// Each Java installation's own list (cacerts, or jssecacerts if
	// there is one).
	names := containers.Read(root) // for Java inside containers
	for _, j := range report.Java {
		read.AddJavaStore(root, j.Path, inContainer(names, root, j.Path))
	}
	read.AddBundles(root, found.caBundles) // found by the disk search
	read.AddNodeLists(root, found.nodeLists)
	read.AddGoLists(root, found.goRootLists)
	read.AddChromiumLists(root, found.chromiumLists)
	read.AddRubyGems(root, found.rubyCerts)
	read.MarkLinks(root) // which other names are links, which copies
	addTrustStores(report, read, folders, users, now)
	return read
}

// onlyContainers says whether every Java using a store is inside a
// container, whose list is not compared with this machine's.
func onlyContainers(javaHomes []string) bool {
	for _, home := range javaHomes {
		if containers.Top(home) == "" {
			return false
		}
	}
	return len(javaHomes) > 0
}

// openSSLFolders lists the OPENSSLDIR folders of OpenSSL and LibreSSL,
// and the libraries that use each.
func openSSLFolders(libraries []libfiles.Found) (folders []string, users map[string][]string) {
	folders, users = []string{}, map[string][]string{}
	for _, library := range libraries {
		if library.OpenSSLDir == "" { // OpenSSL and LibreSSL
			continue
		}
		if users[library.OpenSSLDir] == nil {
			folders = append(folders, library.OpenSSLDir)
		}
		users[library.OpenSSLDir] = append(users[library.OpenSSLDir], library.Path)
	}
	return folders, users
}

// addTrustStores adds what was read to the report. folders are the
// OPENSSLDIR folders looked in, and users the libraries using each.
func addTrustStores(report *Report, read *truststore.Result, folders []string, users map[string][]string, now time.Time) {
	report.Notes = append(report.Notes, read.Notes...)
	report.Problems = append(report.Problems, read.Problems...)
	for _, refused := range read.Refused {
		report.RefusedCAs = append(report.RefusedCAs, RefusedCAs{Path: refused.Path, Count: refused.Count, Note: refused.Note})
	}

	inSystemStore := map[string]bool{}
	reported := map[string]bool{} // roots kept (self-signed, not expired), for the notes
	haveSystemStore := false
	for _, store := range read.Stores {
		entry := TrustStore{
			Kind: store.Kind, Path: store.Path, AlsoAt: orEmpty(store.AlsoAt), Links: store.Links, UsedBy: []string{},
			Note: store.Note, Roots: []TrustedRoot{},
		}
		for _, dir := range store.OpenSSLDirs {
			entry.UsedBy = append(entry.UsedBy, users[dir]...)
		}
		entry.UsedBy = append(entry.UsedBy, store.JavaHomes...)
		for _, certificate := range store.Certificates {
			fingerprint := truststore.Fingerprint(certificate)
			if store.Kind == truststore.KindSystem {
				haveSystemStore = true
				inSystemStore[fingerprint] = true
			}
			if !truststore.IsSelfSigned(certificate) {
				entry.NotSelfSignedLeftOut++
				continue
			}
			if now.After(certificate.NotAfter) {
				entry.ExpiredLeftOut++
				continue
			}
			trusted := TrustedRoot{
				Subject:            certinfo.DistinguishedName(certificate.Subject),
				SHA256Fingerprint:  fingerprint,
				SubjectKeyID:       hex.EncodeToString(certificate.SubjectKeyId),
				NotBefore:          certificate.NotBefore.UTC(),
				NotAfter:           certificate.NotAfter.UTC(),
				SignatureAlgorithm: certinfo.SignatureAlgorithmName(certificate),
				PublicKey:          certinfo.DescribePublicKey(certificate),
				// Only when the certificate says so: old version 1 roots
				// have no basic constraints at all, and are CAs.
				NotACA: certificate.BasicConstraintsValid && !certificate.IsCA,
				Source: SourceDistribution,
			}
			if file, added := read.AddedLocally[fingerprint]; added {
				trusted.Source, trusted.AddedFrom = SourceAddedLocally, file
			}
			// Windows says itself where each root came from.
			if details, found := store.Windows[fingerprint]; found {
				trusted.Source = details.Source
				trusted.FriendlyName, trusted.TrustedFor, trusted.Limits = details.FriendlyName, details.TrustedFor, details.Limits
				if trusted.Source != SourceAddedLocally {
					trusted.AddedFrom = ""
				}
			}
			if trusted.Source != SourceDistribution || trusted.NotACA {
				details := certinfo.DescribeDetails(certificate)
				trusted.SerialNumber, trusted.Details = certificate.SerialNumber.Text(16), &details
			}
			if trusted.Source == SourceAddedLocally {
				entry.AddedLocally++
			}
			entry.Roots = append(entry.Roots, trusted)
			reported[fingerprint] = true
		}
		report.TrustStores = append(report.TrustStores, entry)

		// Each Java says which list it uses.
		for i := range report.Java {
			if slices.Contains(store.JavaHomes, report.Java[i].Path) {
				report.Java[i].TrustStore = store.Path
			}
		}
	}

	// An OpenSSL whose OPENSSLDIR has neither a CA file nor a CA folder
	// trusts no CA unless the program names its own (FreeBSD's openssl
	// package, for one).
	covered := map[string]bool{}
	for _, store := range read.Stores {
		for _, dir := range store.OpenSSLDirs {
			covered[dir] = true
		}
	}
	for _, dir := range folders {
		if !covered[dir] {
			report.Notes = append(report.Notes, "OpenSSL at "+strings.Join(users[dir], ", ")+" has no default CA file ("+dir+
				"/cert.pem) or CA folder ("+dir+"/certs) with certificates in it: programs using it trust no certificate authority unless they name their own list.")
		}
	}

	// A Java list or CA bundle that trusts roots the system's does not:
	// Java builds such as Temurin ship their own list, and a
	// distribution's shared Java copy can keep roots since dropped from
	// the system's (Debian's /etc/ssl/certs/java/cacerts). Counted on the
	// store (a column of the report's stores table), each root marked.
	// Not on Windows, whose AuthRoot holds only the roots fetched so far.
	if haveSystemStore && runtime.GOOS != "windows" {
		for i := range report.TrustStores {
			store := &report.TrustStores[i]
			if store.Kind != truststore.KindApplicationBundle && store.Kind != truststore.KindJavaCACerts &&
				store.Kind != truststore.KindJavaJSSECACerts || onlyContainers(store.UsedBy) {
				continue
			}
			for k := range store.Roots {
				if !inSystemStore[store.Roots[k].SHA256Fingerprint] {
					store.Roots[k].NotInSystemStore = true
					store.NotInSystemStore++
				}
			}
		}
	}

	// A CA added locally is often missing from a Java installation's own
	// list (Temurin and other builds ship their own cacerts), so Java
	// programs there do not trust it. Recorded on the store (a column of
	// the report's table of roots added locally).
	subjects := map[string]string{} // fingerprint -> subject
	for _, store := range read.Stores {
		for _, certificate := range store.Certificates {
			subjects[truststore.Fingerprint(certificate)] = certinfo.DistinguishedName(certificate.Subject)
		}
	}
	for _, store := range read.Stores {
		if len(store.JavaHomes) == 0 || store.Kind == truststore.KindSystem || onlyContainers(store.JavaHomes) {
			continue // a Java using the system's list has the CA
		}
		has := map[string]bool{}
		for _, certificate := range store.Certificates {
			has[truststore.Fingerprint(certificate)] = true
		}
		missing := []MissingRoot{}
		for fingerprint, file := range read.AddedLocally {
			if !has[fingerprint] && reported[fingerprint] { // not expired ones
				missing = append(missing, MissingRoot{Subject: subjects[fingerprint], SHA256Fingerprint: fingerprint, AddedIn: file})
			}
		}
		sort.Slice(missing, func(a, b int) bool { return missing[a].Subject < missing[b].Subject })
		for i := range report.TrustStores {
			if report.TrustStores[i].Path == store.Path && len(missing) > 0 {
				report.TrustStores[i].MissingAddedLocally = missing
			}
		}
	}

	// A CA added locally but missing from the system store has not been
	// taken in yet: the store is only remade by update-ca-trust (Red Hat)
	// or update-ca-certificates (Debian, Alpine, SUSE), or certctl
	// rehash (FreeBSD).
	if haveSystemStore {
		files := []string{}
		for fingerprint, file := range read.AddedLocally {
			if !inSystemStore[fingerprint] {
				files = append(files, file)
			}
		}
		sort.Strings(files)
		for _, file := range unique(files) {
			report.Notes = append(report.Notes, "The CA in "+file+" was added locally but is not in the system trust store, so it is not trusted yet: "+
				"the store is only remade by update-ca-trust (Red Hat family), update-ca-certificates (Debian, Ubuntu, Alpine, SUSE) or certctl rehash (FreeBSD).")
		}
	}
}

// rootName names a root in findings: its subject, or its fingerprint if
// it has none.
func rootName(r TrustedRoot) string {
	if strings.TrimSpace(r.Subject) != "" {
		return r.Subject
	}
	return "SHA-256 " + r.SHA256Fingerprint
}

// unique removes repeats from a sorted list.
func unique(sorted []string) []string {
	result := []string{}
	for i, item := range sorted {
		if i == 0 || item != sorted[i-1] {
			result = append(result, item)
		}
	}
	return result
}
