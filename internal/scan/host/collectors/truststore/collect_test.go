package truststore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
	"github.com/clavesight/clavesight/internal/scan/host/certread"
	"github.com/clavesight/clavesight/internal/subject"
)

// The time of the scan in these tests.
var scanned = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

// certificate makes a certificate signed with its own key. change sets it apart
// from a normal root that is valid at the time of the scan.
func certificate(t *testing.T, name string, change func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(0xabc), Subject: pkix.Name{CommonName: name},
		NotBefore: scanned.Add(-time.Hour), NotAfter: scanned.Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	issuer := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}}
	if change != nil {
		change(template)
		issuer.Subject = template.Issuer
		if template.Issuer.CommonName == "" {
			issuer.Subject = template.Subject
		}
	}
	data, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	made, err := x509.ParseCertificate(data)
	if err != nil {
		t.Fatal(err)
	}
	return made
}

// subjects gives the names of a store's roots.
func subjects(store trustreport.Store) string {
	names := []string{}
	for _, root := range store.Roots {
		names = append(names, strings.TrimPrefix(root.Subject, "CN="))
	}
	return strings.Join(names, ",")
}

// TestWhichRootsAreReported has a system store with one of each kind of
// certificate.
func TestWhichRootsAreReported(t *testing.T) {
	root := certificate(t, "Root", nil)
	added := certificate(t, "Added", nil)
	expired := certificate(t, "Expired", func(c *x509.Certificate) { c.NotAfter = scanned.Add(-time.Second) })
	lastSecond := certificate(t, "Last second", func(c *x509.Certificate) { c.NotAfter = scanned })
	intermediate := certificate(t, "Intermediate", func(c *x509.Certificate) { c.Issuer.CommonName = "Root" })
	server := certificate(t, "Server", func(c *x509.Certificate) { c.IsCA = false })
	old := certificate(t, "Old", func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = false, false })
	read := &Result{
		Stores: []Store{{Kind: KindSystem, Path: "/system.pem", Note: "a note", OpenSSLDirs: []string{"/ssl"},
			Certificates: []*x509.Certificate{root, added, expired, lastSecond, intermediate, server, old}}},
		AddedLocally: map[string]string{certread.Fingerprint(added): "/added.crt"},
		Refused:      []Refused{{Path: "/refused", Count: 2, Note: "why"}},
		Notes:        []string{"first note"}, Problems: []string{"first problem"},
	}
	report := &hostreport.Report{}
	AddToReport(report, read, []string{"/ssl"}, map[string][]string{"/ssl": {"OpenSSL 3"}}, scanned)

	store := report.TrustStores[0]
	if got := subjects(store); got != "Root,Added,Last second,Server,Old" {
		t.Errorf("roots: %s", got)
	}
	if store.ExpiredLeftOut != 1 || store.NotSelfSignedLeftOut != 1 || store.AddedLocally != 1 {
		t.Errorf("counts: %+v", store)
	}
	if !reflect.DeepEqual(store.UsedBy, []string{"OpenSSL 3"}) || store.AlsoAt == nil || store.Note != "a note" {
		t.Errorf("store: %+v", store)
	}
	for _, r := range store.Roots {
		isAdded, isServer := r.Subject == "CN=Added", r.Subject == "CN=Server"
		// An old root without basic constraints is a CA.
		if r.NotACA != isServer || (r.Source == trustreport.SourceAddedLocally) != isAdded || (r.AddedFrom == "/added.crt") != isAdded {
			t.Errorf("%s: %+v", r.Subject, r)
		}
		// The details are kept of those that someone may have to act on.
		if (r.Details != nil) != (isAdded || isServer) || (r.SerialNumber == "abc") != (isAdded || isServer) {
			t.Errorf("%s: details %v, serial number %q", r.Subject, r.Details, r.SerialNumber)
		}
	}
	if !reflect.DeepEqual(report.RefusedCAs, []trustreport.RefusedCAs{{Path: "/refused", Count: 2, Note: "why"}}) {
		t.Errorf("refused: %+v", report.RefusedCAs)
	}
	if !reflect.DeepEqual(report.Notes, read.Notes) || !reflect.DeepEqual(report.Problems, read.Problems) {
		t.Errorf("notes %q, problems %q", report.Notes, report.Problems)
	}
}

// TestJavaStores compares Java's own lists with the system's.
func TestJavaStores(t *testing.T) {
	common, dropped := certificate(t, "Common", nil), certificate(t, "Dropped", nil)
	// A CA that was renewed: two certificates with one name.
	first, second := certificate(t, "Corporate", nil), certificate(t, "Corporate", nil)
	expired := certificate(t, "Expired", func(c *x509.Certificate) { c.NotAfter = scanned.Add(-time.Second) })
	pending := certificate(t, "Pending", nil)
	list := func(certificates ...*x509.Certificate) []*x509.Certificate { return certificates }
	stores := []Store{
		{Kind: KindSystem, Path: "/system.pem", JavaHomes: []string{"/java/linked"}, Certificates: list(common, first, second, expired)},
		{Kind: KindJavaCACerts, Path: "/java/own/cacerts", JavaHomes: []string{"/java/own"}, Certificates: list(common, dropped)},
		{Kind: KindJavaJSSECACerts, Path: "/java/full/jssecacerts", JavaHomes: []string{"/java/full"}, Certificates: list(common, first, second)},
		{Kind: KindJavaCACerts, Path: "/box/cacerts", JavaHomes: []string{"/var/lib/docker/overlay2/abc/diff/java"}, Certificates: list(common, dropped, dropped)},
		{Kind: KindApplicationBundle, Path: "/bundle.pem", Certificates: list(dropped)},
		{Kind: KindOpenSSLFile, Path: "/opt/cert.pem", Certificates: list(dropped)},
	}
	added := map[string]string{certread.Fingerprint(first): "/one.crt", certread.Fingerprint(second): "/two.crt",
		certread.Fingerprint(expired): "/expired.crt", certread.Fingerprint(pending): "/pending.crt"}
	var before []trustreport.MissingRoot
	for range 20 { // in the same order each time
		report := &hostreport.Report{Java: []javareport.Installation{{Path: "/java/own"}, {Path: "/java/linked"}, {Path: "/java/other"}}}
		AddToReport(report, &Result{Stores: stores, AddedLocally: added}, nil, nil, scanned)

		if got := []string{report.Java[0].TrustStore, report.Java[1].TrustStore, report.Java[2].TrustStore}; !reflect.DeepEqual(got, []string{"/java/own/cacerts", "/system.pem", ""}) {
			t.Fatalf("Java's lists: %q", got)
		}
		for i, store := range report.TrustStores {
			missing := 0
			if store.Path == "/java/own/cacerts" {
				missing = 2 // not the expired one, nor the one that is nowhere yet
			}
			if len(store.MissingAddedLocally) != missing {
				t.Fatalf("%s lacks %+v", store.Path, store.MissingAddedLocally)
			}
			// Not compared: the system's own, an OpenSSL's, and a container's.
			extra := 0
			if runtime.GOOS != "windows" && (i == 1 || i == 4) {
				extra = 1
			}
			marked := 0
			for _, root := range store.Roots {
				if root.NotInSystemStore {
					marked++
				}
			}
			if store.NotInSystemStore != extra || marked != extra {
				t.Fatalf("%s: %d not in the system's, %d marked", store.Path, store.NotInSystemStore, marked)
			}
		}
		missing := report.TrustStores[1].MissingAddedLocally
		if before != nil && !reflect.DeepEqual(missing, before) {
			t.Fatal("the missing roots change places from one scan to the next")
		}
		before = missing
		if len(report.Notes) != 1 || !strings.Contains(report.Notes[0], "The CA in /pending.crt was added locally but is not in the system trust store") {
			t.Fatalf("notes: %q", report.Notes)
		}
	}
	if before[0].Subject != "CN=Corporate" || !strings.HasSuffix(before[0].AddedIn, ".crt") {
		t.Errorf("missing: %+v", before)
	}
}

// TestNoSystemStore checks that nothing is compared with a list that is not
// there, and what is said of an OpenSSL without a list.
func TestNoSystemStore(t *testing.T) {
	own, added := certificate(t, "Own", nil), certificate(t, "Added", nil)
	read := &Result{Stores: []Store{{Kind: KindApplicationBundle, Path: "/b.pem", OpenSSLDirs: []string{"/has"}, Certificates: []*x509.Certificate{own}}},
		AddedLocally: map[string]string{certread.Fingerprint(added): "/added.crt"}}
	report := &hostreport.Report{}
	AddToReport(report, read, []string{"/has", "/has/not"}, map[string][]string{"/has/not": {"OpenSSL 1", "OpenSSL 2"}}, scanned)
	if report.TrustStores[0].NotInSystemStore != 0 {
		t.Error("compared with a system store that is not there")
	}
	if len(report.Notes) != 1 || !strings.HasPrefix(report.Notes[0], "OpenSSL at OpenSSL 1, OpenSSL 2 has no default CA file (/has/not/cert.pem)") {
		t.Errorf("notes: %q", report.Notes)
	}
}

// TestWindowsRoots checks that Windows' own word on a root is taken.
func TestWindowsRoots(t *testing.T) {
	policy, local := certificate(t, "Policy", nil), certificate(t, "Local", nil)
	details := map[string]WindowsDetails{
		certread.Fingerprint(policy): {Source: SourceGroupPolicy, FriendlyName: "Ours", TrustedFor: []string{"code signing"}, Limits: []string{"a limit"}},
		certread.Fingerprint(local):  {Source: SourceAddedLocally},
	}
	// The same root is in ROOT too, where it is one that was added.
	added := map[string]string{certread.Fingerprint(policy): `HKLM\ROOT`, certread.Fingerprint(local): `HKLM\ROOT`}
	report := &hostreport.Report{}
	AddToReport(report, &Result{Stores: []Store{{Kind: KindSystem, Path: `HKLM\Policy`, Windows: details,
		Certificates: []*x509.Certificate{policy, local}}}, AddedLocally: added}, nil, nil, scanned)
	roots := report.TrustStores[0].Roots
	if roots[0].Source != SourceGroupPolicy || roots[0].AddedFrom != "" || roots[0].FriendlyName != "Ours" ||
		len(roots[0].TrustedFor) != 1 || len(roots[0].Limits) != 1 || roots[0].Details == nil {
		t.Errorf("from group policy: %+v", roots[0])
	}
	if roots[1].Source != SourceAddedLocally || roots[1].AddedFrom != `HKLM\ROOT` || report.TrustStores[0].AddedLocally != 1 {
		t.Errorf("added: %+v", roots[1])
	}
}

// TestSwitchedOffRoot has a root whose every purpose an administrator switched
// off ("Disable all purposes for this certificate"). Windows then keeps an empty
// list of uses, which is not the same as no list: that allows every use.
func TestSwitchedOffRoot(t *testing.T) {
	empty, _ := asn1.Marshal([]asn1.ObjectIdentifier{})
	server, _ := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}, {1, 2, 3}})
	for name, test := range map[string]struct {
		properties map[int][]byte
		uses       string
		limits     string
	}{
		"no list":    {map[int][]byte{}, "", ""},
		"empty list": {map[int][]byte{propEnhancedKeyUsage: empty}, "", "every purpose is switched off, so it is trusted for nothing"},
		"two uses":   {map[int][]byte{propEnhancedKeyUsage: server}, "server authentication, 1.2.3", ""},
		"damaged":    {map[int][]byte{propEnhancedKeyUsage: {1, 2, 3}}, "", ""},
		"no date":    {map[int][]byte{propDisallowedTime: {1}}, "", ""},
	} {
		got := describeProperties(test.properties)
		if strings.Join(got.TrustedFor, ", ") != test.uses || strings.Join(got.Limits, ", ") != test.limits {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// TestDamagedWindowsStores checks that what cannot be read is said.
func TestDamagedWindowsStores(t *testing.T) {
	registry := fakeRegistry{autoUpdateKey: {"EncodedCtl": {1, 2}, "DisallowedCertEncodedCtl": {3}}}
	root := systemCertificates + `\ROOT\Certificates\`
	registry[root+"NOBLOB"] = map[string][]byte{}
	registry[root+"EMPTY"] = map[string][]byte{"Blob": {}}
	registry.add(systemCertificates+`\ROOT`, []byte("not a certificate"), nil)
	registry.add(systemCertificates+`\ROOT`, newRoot(t, "Good"), nil)
	result := ReadWindows(registry)
	problems := strings.Join(result.Problems, "\n")
	if len(result.Problems) != 3 || !strings.Contains(problems, "root program list") || !strings.Contains(problems, "EMPTY: no certificate in its Blob value") {
		t.Errorf("problems:\n%s", problems)
	}
	if len(result.Stores) != 1 || len(result.Stores[0].Certificates) != 1 || len(result.Refused) != 0 {
		t.Errorf("got %+v", result)
	}
	// A message with everything but a list of certificates, and lists cut at
	// every byte.
	if _, err := ctlSubjects(makeCTL()); err == nil {
		t.Error("a list of nothing was read")
	}
	whole := makeCTL(newRoot(t, "a"))
	for i := range whole {
		if _, err := ctlSubjects(whole[:i]); err == nil {
			t.Fatalf("a list cut at %d was read", i)
		}
	}
}

// TestSameCAInTwoFiles has a CA in two files: the report names the same one
// each time.
func TestSameCAInTwoFiles(t *testing.T) {
	root := t.TempDir()
	added := newRoot(t, "Added")
	for _, name := range []string{"b.crt", "a.crt", "c.crt"} {
		put(t, root, "usr/local/share/ca-certificates/"+name, asPEM("CERTIFICATE", added))
		put(t, root, "etc/pki/ca-trust/source/blocklist/"+name, asPEM("CERTIFICATE", added))
	}
	for range 20 {
		result := Read(root, nil)
		for _, file := range result.AddedLocally {
			if file != "/usr/local/share/ca-certificates/a.crt" {
				t.Fatalf("added from %s", file)
			}
		}
		for _, file := range result.RefusedCAs {
			if file != "/etc/pki/ca-trust/source/blocklist/a.crt" {
				t.Fatalf("refused in %s", file)
			}
		}
	}
}

// TestPool checks that the parts that ask for the roots always get an answer.
func TestPool(t *testing.T) {
	work := subject.NewWorkspace()
	if empty := Pool(work); empty == nil || empty.AddedLocally == nil || empty.RefusedCAs == nil {
		t.Errorf("before the stores are read: %+v", empty)
	}
	if runtime.GOOS == "windows" {
		return // it reads the registry of the machine
	}
	root := t.TempDir()
	put(t, root, "etc/ssl/cert.pem", asPEM("CERTIFICATE", newRoot(t, "A")))
	report := &hostreport.Report{ScanStarted: time.Now()}
	Collector{}.Collect(report, root, work)
	if kept := Pool(work); len(kept.Stores) != 1 || len(report.TrustStores) != 1 {
		t.Errorf("kept %+v, reported %+v", kept, report.TrustStores)
	}
}

func TestSmallHelpers(t *testing.T) {
	if got := fmt.Sprint(uniqueNames([]string{"a", "a", "b", "b", "c"})); got != "[a b c]" {
		t.Errorf("unique names: %s", got)
	}
	inside := filepath.ToSlash("/var/lib/docker/overlay2/abc/diff/java")
	for _, test := range []struct {
		homes []string
		want  bool
	}{{nil, false}, {[]string{"/java"}, false}, {[]string{inside}, true}, {[]string{inside, "/java"}, false}} {
		if got := onlyContainers(test.homes); got != test.want {
			t.Errorf("%q: %v", test.homes, got)
		}
	}
}
