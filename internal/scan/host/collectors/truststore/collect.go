package truststore

// Collecting the trust stores: the certificate authorities (CAs) the
// machine's TLS libraries (or, on Windows, the system) trust. The files are
// read by this package's reader (truststore.go, windows.go, keystore.go);
// this file turns them into the report's entries.
//
// Decisions (agreed with the user):
//
//   - Only roots are reported: a store's intermediates and other
//     certificates that are not self-signed are left out (and counted).
//     Intermediates only matter when a server sends them, and the network
//     scan reports those.
//   - Expired roots are left out (and counted): no library accepts them.
//   - A root's own signature is never classified: nothing relies on it.
//     Its key is classified, by the subject (package subject/truststore).
//   - The JSON lists every root; the text report and the CBOM only those
//     that need attention (or were added locally), as the full lists are
//     long and mostly the same everywhere.

import (
	"cmp"
	"crypto/x509"
	"encoding/hex"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
	"github.com/clavesight/clavesight/internal/scan/host/certread"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/rootfinds"
	"github.com/clavesight/clavesight/internal/subject"
)

// Collector reads the trust stores. It holds nothing.
type Collector struct{}

var (
	_ subject.Collecting = Collector{}
	_ subject.Searcher   = Collector{}
)

// poolSlot is where the trust stores' reading is kept in the scan's
// workspace (*subject.Workspace), for the parts that check certificates
// against the trusted roots. Pool gets it back.
var poolSlot = subject.NewSlot[*Result]("trust-stores")

// Pool gives what the trust stores read, from the scan's workspace, or an
// empty result if the subject did not run. A subject that uses it says so in its
// Needs (subject.Needing).
func Pool(work *subject.Workspace) *Result {
	if read, ok := poolSlot.Kept(work); ok {
		return read
	}
	return &Result{AddedLocally: map[string]string{}, RefusedCAs: map[string]string{}}
}

// Collect reads the trust stores: on Windows the registry's, elsewhere the
// files of the system's store and of each OpenSSL. It runs after the
// libraries and the Java installations are known (each Java has its own
// list), and after the disk search, which noted the CA bundles and the
// programs with a list of their own. A root is expired if it was when the
// scan started.
func (Collector) Collect(report *hostreport.Report, root string, work *subject.Workspace) {
	var read *Result
	var folders []string
	var users map[string][]string
	if runtime.GOOS == "windows" {
		read = ReadSystemWindows()
		report.Notes = append(report.Notes, "Only the machine's certificate stores are read, not each user's own (a user can add roots that only their programs trust).")
	} else {
		openSSL := rootfinds.OpenSSLIn(work)
		folders, users = openSSL.Folders, openSSL.Users
		read = Read(root, folders)
	}

	// Each Java installation's own list (cacerts, or jssecacerts if
	// there is one).
	names := containers.Read(root) // for Java inside containers
	for _, j := range report.Java {
		read.AddJavaStore(root, j.Path, inContainer(names, root, j.Path))
	}
	// Found by the disk search. Those in images and containers go in a list of their own.
	bundles, bundlesThere := split(work.Notes(BundleTopic))
	nodes, nodesThere := split(work.Notes(rootfinds.NodeLists))
	read.AddBundles(root, bundles)
	read.AddNodeLists(root, nodes)
	read.AddGoLists(root, work.Notes(rootfinds.GoLists))
	read.AddChromiumLists(root, work.Notes(rootfinds.ChromiumLists))
	read.AddRubyGems(root, work.Notes(RubyGemsTopic))
	read.MarkLinks(root) // which other names are links, which copies
	AddToReport(report, read, folders, users, report.ScanStarted)
	newContainerReader(report).carried(root, bundlesThere, nodesThere)
	poolSlot.Keep(work, read)
}

// split parts the files of this machine from those in images and containers.
func split(paths []string) (own, there []string) {
	for _, path := range paths {
		if containerpaths.Top(path) == "" {
			own = append(own, path)
		} else {
			there = append(there, path)
		}
	}
	return own, there
}

// inContainer gives how to read files for something at path inside a
// container, or nil if it is not in one.
func inContainer(names *containers.Names, root, path string) func(string) string {
	if view := names.View(root, path); view != nil {
		return view.Locate
	}
	return nil
}

// onlyContainers says whether every Java using a store is inside a
// container, whose list is not compared with this machine's.
func onlyContainers(javaHomes []string) bool {
	for _, home := range javaHomes {
		if containerpaths.Top(home) == "" {
			return false
		}
	}
	return len(javaHomes) > 0
}

// orEmpty turns nil into an empty list, so the JSON shows [] rather than
// null.
func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// AddToReport adds what was read to the report (exported for the scan's
// tests, which feed it stores built by hand). folders are the
// OPENSSLDIR folders looked in, and users the libraries using each.
func AddToReport(report *hostreport.Report, read *Result, folders []string, users map[string][]string, now time.Time) {
	report.Notes = append(report.Notes, read.Notes...)
	report.Problems = append(report.Problems, read.Problems...)
	for _, refused := range read.Refused {
		report.RefusedCAs = append(report.RefusedCAs, trustreport.RefusedCAs{Path: refused.Path, Count: refused.Count, Note: refused.Note})
	}

	inSystemStore := map[string]bool{}
	reported := map[string]bool{} // roots kept (self-signed, not expired), for the notes
	haveSystemStore := false
	for _, store := range read.Stores {
		entry := trustreport.Store{
			Kind: store.Kind, Path: store.Path, AlsoAt: orEmpty(store.AlsoAt), Links: store.Links, UsedBy: []string{},
			Note: store.Note, Roots: []trustreport.Root{},
		}
		for _, dir := range store.OpenSSLDirs {
			entry.UsedBy = append(entry.UsedBy, users[dir]...)
		}
		entry.UsedBy = append(entry.UsedBy, store.JavaHomes...)
		for _, certificate := range store.Certificates {
			fingerprint := certread.Fingerprint(certificate)
			if store.Kind == KindSystem {
				haveSystemStore = true
				inSystemStore[fingerprint] = true
			}
			if !IsSelfSigned(certificate) {
				entry.NotSelfSignedLeftOut++
				continue
			}
			if now.After(certificate.NotAfter) {
				entry.ExpiredLeftOut++
				continue
			}
			source, addedFrom := trustreport.SourceDistribution, ""
			if file, added := read.AddedLocally[fingerprint]; added {
				source, addedFrom = trustreport.SourceAddedLocally, file
			}
			// Windows says itself where each root came from.
			details, fromWindows := store.Windows[fingerprint]
			if fromWindows {
				source = details.Source
				if source != trustreport.SourceAddedLocally {
					addedFrom = ""
				}
			}
			trusted := describeRoot(certificate, source, addedFrom)
			if fromWindows {
				trusted.FriendlyName, trusted.TrustedFor, trusted.Limits = details.FriendlyName, details.TrustedFor, details.Limits
			}
			if trusted.Source == trustreport.SourceAddedLocally {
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
			if store.Kind != KindApplicationBundle && store.Kind != KindJavaCACerts &&
				store.Kind != KindJavaJSSECACerts || onlyContainers(store.UsedBy) {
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
			subjects[certread.Fingerprint(certificate)] = certinfo.DistinguishedName(certificate.Subject)
		}
	}
	for _, store := range read.Stores {
		if len(store.JavaHomes) == 0 || store.Kind == KindSystem || onlyContainers(store.JavaHomes) {
			continue // a Java using the system's list has the CA
		}
		has := map[string]bool{}
		for _, certificate := range store.Certificates {
			has[certread.Fingerprint(certificate)] = true
		}
		missing := []trustreport.MissingRoot{}
		for fingerprint, file := range read.AddedLocally {
			if !has[fingerprint] && reported[fingerprint] { // not expired ones
				missing = append(missing, trustreport.MissingRoot{Subject: subjects[fingerprint], SHA256Fingerprint: fingerprint, AddedIn: file})
			}
		}
		// By name, then by fingerprint: a CA that was renewed has two
		// certificates with one name.
		slices.SortFunc(missing, func(a, b trustreport.MissingRoot) int {
			return cmp.Or(cmp.Compare(a.Subject, b.Subject), cmp.Compare(a.SHA256Fingerprint, b.SHA256Fingerprint))
		})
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
		for _, file := range uniqueNames(files) {
			report.Notes = append(report.Notes, "The CA in "+file+" was added locally but is not in the system trust store, so it is not trusted yet: "+
				"the store is only remade by update-ca-trust (Red Hat family), update-ca-certificates (Debian, Ubuntu, Alpine, SUSE) or certctl rehash (FreeBSD).")
		}
	}
}

// describeRoot turns a root into the report's entry for it.
func describeRoot(certificate *x509.Certificate, source, addedFrom string) trustreport.Root {
	root := trustreport.Root{
		Subject:            certinfo.DistinguishedName(certificate.Subject),
		SHA256Fingerprint:  certread.Fingerprint(certificate),
		SubjectKeyID:       hex.EncodeToString(certificate.SubjectKeyId),
		NotBefore:          certificate.NotBefore.UTC(),
		NotAfter:           certificate.NotAfter.UTC(),
		SignatureAlgorithm: certinfo.SignatureAlgorithmName(certificate),
		PublicKey:          certinfo.DescribePublicKey(certificate),
		// Only when the certificate says so: old version 1 roots
		// have no basic constraints at all, and are CAs.
		NotACA: certificate.BasicConstraintsValid && !certificate.IsCA,
		Source: source, AddedFrom: addedFrom,
	}
	if source != trustreport.SourceDistribution || root.NotACA {
		details := certinfo.DescribeDetails(certificate)
		root.SerialNumber, root.Details = certificate.SerialNumber.Text(16), &details
	}
	return root
}

// uniqueNames removes repeats from a sorted list.
func uniqueNames(sorted []string) []string {
	result := []string{}
	for i, item := range sorted {
		if i == 0 || item != sorted[i-1] {
			result = append(result, item)
		}
	}
	return result
}
