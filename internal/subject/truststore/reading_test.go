package truststore

import (
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// commonNames gives the names of a store's certificates, in their order.
func commonNames(store Store) string {
	names := []string{}
	for _, c := range store.Certificates {
		names = append(names, c.Subject.CommonName)
	}
	return strings.Join(names, ",")
}

// TestAddBundles checks which files count as a bundle and whose each is.
func TestAddBundles(t *testing.T) {
	root := t.TempDir()
	three := func(letter string) string {
		return asPEM("CERTIFICATE", newRoot(t, letter+"1"), newRoot(t, letter+"2"), newRoot(t, letter+"3"))
	}
	files := []struct{ path, text, note string }{
		{"/py/certifi/cacert.pem", three("a"), "Python's certifi package"},
		{"/py/grpc/_cython/roots.pem", three("b"), "gRPC's own list"},
		{"/app/roots.pem", three("c"), "carried by a program or package"},
		{"/py/grpc/cacert.pem", three("d"), "carried by a program or package"},
		{"/app/two/cacert.pem", asPEM("CERTIFICATE", newRoot(t, "1"), newRoot(t, "2")), ""}, // a private CA's own
	}
	paths := []string{"/not/there/cacert.pem"}
	for _, file := range files {
		put(t, root, file.path, file.text)
		paths = append(paths, file.path)
	}
	result := &Result{}
	result.AddBundles(root, paths)
	if len(result.Stores) != 4 || len(result.Problems) != 0 {
		t.Fatalf("%d stores, problems %q", len(result.Stores), result.Problems)
	}
	for i, store := range result.Stores {
		if store.Path != files[i].path || !strings.HasPrefix(store.Note, files[i].note) || store.Kind != KindApplicationBundle {
			t.Errorf("%s: %s, %q", files[i].path, store.Path, store.Note)
		}
	}
}

// TestNodeList has a program with certificates in it as Node.js keeps them:
// texts that follow each other after a zero byte.
func TestNodeList(t *testing.T) {
	root := t.TempDir()
	text := func(names ...string) string {
		all := "\x7fELF code\x00"
		for _, name := range names {
			all += strings.TrimSpace(asPEM("CERTIFICATE", newRoot(t, name))) + "\x00"
		}
		return all
	}
	broken := "-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\x00" +
		"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\x00"
	put(t, root, "/node", text("a", "b")+broken+text("c")+"-----BEGIN CERTIFICATE-----\ncut short")
	put(t, root, "/few", text("a", "b"))
	result := &Result{}
	result.AddNodeLists(root, []string{"/missing", "/few", "/node"})
	if len(result.Stores) != 1 || result.Stores[0].Path != "/node" || commonNames(result.Stores[0]) != "a,b,c" {
		t.Errorf("got %+v", result.Stores)
	}
	if got := parseEmbeddedCertificates(nil); len(got) != 0 {
		t.Errorf("in nothing: %v", got)
	}
}

// TestListsInPrograms: a program with too few certificates, or that is not
// there, has no list.
func TestListsInPrograms(t *testing.T) {
	root := t.TempDir()
	a, b, c := newRoot(t, "a"), newRoot(t, "b"), newRoot(t, "c")
	put(t, root, "/same", string(slices.Concat(a, a, a))) // three times one certificate is one
	put(t, root, "/list", "start"+string(slices.Concat(a, b, c))+"end")
	result := &Result{}
	result.AddGoLists(root, []string{"/missing", "/same", "/list"})
	if len(result.Stores) != 1 || commonNames(result.Stores[0]) != "a,b,c" {
		t.Errorf("got %+v", result.Stores)
	}
}

// TestRubyGemsFolders: the certificates of one installation are one store,
// whatever case its path is in, and a file that is gone is passed over.
func TestRubyGemsFolders(t *testing.T) {
	root := t.TempDir()
	put(t, root, "/r/rubygems/ssl_certs/one/a.pem", asPEM("CERTIFICATE", newRoot(t, "a")))
	put(t, root, "/r/rubygems/ssl_certs/b.pem", asPEM("CERTIFICATE", newRoot(t, "b")))
	put(t, root, "/s/rubygems/ssl_certs/c.pem", asPEM("CERTIFICATE", newRoot(t, "c")))
	result := &Result{}
	result.AddRubyGems(root, []string{"/r/rubygems/ssl_certs/one/a.pem", "/s/rubygems/ssl_certs/c.pem", "/gone/rubygems/ssl_certs/x.pem", "/r/rubygems/ssl_certs/b.pem"})
	got := []string{}
	for _, store := range result.Stores {
		got = append(got, store.Path+": "+commonNames(store))
	}
	if want := []string{"/r/rubygems/ssl_certs: a,b", "/s/rubygems/ssl_certs: c"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	for path, want := range map[string]bool{`/Ruby/RubyGems/SSL_certs/A.PEM`: true, "/rubygems/ssl_certs/readme": false, "/ssl_certs/a.pem": false} {
		if IsRubyGemsCertificate(path) != want {
			t.Errorf("%s: want %v", path, want)
		}
	}
}

// TestSameList: a list that is there under several names is one store, which
// knows each name and user once.
func TestSameList(t *testing.T) {
	a, b := certificate(t, "a", nil), certificate(t, "b", nil)
	result := &Result{}
	first := Store{Path: "/one", OpenSSLDirs: []string{"/ssl"}, JavaHomes: []string{"/java"}, Certificates: unique(append([]*x509.Certificate{a, b}, a))}
	other := Store{Path: "/two", AlsoAt: []string{"/one", "/three"}, OpenSSLDirs: []string{"/ssl", "/ssl2"}, JavaHomes: []string{"/java", "/java2"}, Certificates: []*x509.Certificate{b, a}}
	for _, store := range []Store{first, other, other, {Path: "/empty"}, {Path: "/half", Certificates: []*x509.Certificate{a}}} {
		result.addStore(store)
	}
	if len(result.Stores) != 2 {
		t.Fatalf("%d stores", len(result.Stores))
	}
	got := fmt.Sprint(result.Stores[0].AlsoAt, result.Stores[0].OpenSSLDirs, result.Stores[0].JavaHomes)
	if got != "[/two /three] [/ssl /ssl2] [/java /java2]" {
		t.Errorf("got %s", got)
	}
}

// TestUnreadableStores checks what is said of files that are there and cannot
// be used.
func TestUnreadableStores(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc/ssl/cert.pem"), 0o755); err != nil { // a folder in its place
		t.Fatal(err)
	}
	put(t, root, "etc/ssl/certs/ca-certificates.crt", asPEM("CERTIFICATE", newRoot(t, "a"), []byte("damaged")))
	put(t, root, "opt/ssl/certs/0a1b2c3d.0", "nothing in it")
	if err := os.MkdirAll(filepath.Join(root, "opt/ssl/certs/0a1b2c3d.1"), 0o755); err != nil {
		t.Fatal(err)
	}
	put(t, root, "java/lib/security/cacerts", "neither format")
	put(t, root, "usr/local/share/certs/ca-root-nss.crt", asPEM("CERTIFICATE", newRoot(t, "package's")))
	put(t, root, "usr/local/share/certs/mine.crt", asPEM("CERTIFICATE", newRoot(t, "mine")))
	put(t, root, "usr/local/share/certs/README", "words")
	put(t, root, "usr/local/share/certs/other/not.crt", asPEM("CERTIFICATE", newRoot(t, "deeper")))
	result := Read(root, []string{"/opt/ssl"})
	result.AddJavaStore(root, "/java", nil)
	problems := strings.Join(result.Problems, "\n")
	for _, want := range []string{"could not read the trust store /etc/ssl/cert.pem: ", "1 certificate in /etc/ssl/certs/ca-certificates.crt could not be read", "could not read the Java trust store "} {
		if !strings.Contains(problems, want) {
			t.Errorf("no %q in\n%s", want, problems)
		}
	}
	if len(result.Problems) != 3 || len(result.Stores) != 2 {
		t.Errorf("%d stores, problems:\n%s", len(result.Stores), problems)
	}
	// Of FreeBSD's folder, only what lies directly in it and is not the
	// package's list.
	if got := fmt.Sprint(len(result.AddedLocally), result.AddedLocally); !strings.HasPrefix(got, "1 ") || !strings.Contains(got, "/usr/local/share/certs/mine.crt") {
		t.Errorf("added: %s", got)
	}
}

// TestJavaInContainer: a Java in a container is read where the container's
// files are, and jssecacerts comes before cacerts.
func TestJavaInContainer(t *testing.T) {
	root := longTempDir(t)
	list := string(readTestdata(t, "keytool-jks"))
	for _, path := range []string{"layer/java/lib/security/cacerts", "java/lib/security/jssecacerts"} {
		put(t, root, path, list)
	}
	put(t, root, "java/lib/security/cacerts", "must not be read")
	result := &Result{}
	result.AddJavaStore(root, "/java", nil)
	if len(result.Stores) != 1 || result.Stores[0].Kind != KindJavaJSSECACerts || len(result.Problems) != 0 {
		t.Fatalf("got %+v, problems %q", result.Stores, result.Problems)
	}
	inside := &Result{}
	inside.AddJavaStore(root, "/box/java", func(path string) string {
		return filepath.Join(root, "layer", strings.TrimPrefix(filepath.ToSlash(path), "/box"))
	})
	if len(inside.Stores) != 1 || inside.Stores[0].Kind != KindJavaCACerts || filepath.ToSlash(inside.Stores[0].Path) != "/layer/java/lib/security/cacerts" ||
		len(inside.Stores[0].AlsoAt) != 1 || filepath.ToSlash(inside.Stores[0].AlsoAt[0]) != "/box/java/lib/security/cacerts" {
		t.Errorf("in a container: %+v", inside.Stores)
	}
	if runtime.GOOS != "windows" {
		outside := filepath.Join(t.TempDir(), "elsewhere")
		put(t, "", outside, "x")
		if err := os.Symlink(outside, filepath.Join(root, "out")); err != nil {
			t.Fatal(err)
		}
		if got := realPath(root, "/out"); got != "/out" {
			t.Errorf("a link that leaves the folder: %s", got)
		}
	}
}

// drawn is a Drawing that keeps what the section writes. Whatever it does not
// use is left to the embedded nil interface.
type drawn struct {
	subject.Drawing
	text *strings.Builder
}

func (d drawn) put(text string)                        { d.text.WriteString(text + "\n") }
func (d drawn) Heading(title string)                   { d.put(title) }
func (d drawn) Explain(string)                         {}
func (d drawn) Gap()                                   {}
func (d drawn) Label(_ int, text string)               { d.put(text) }
func (d drawn) Note(text string)                       { d.put(text) }
func (d drawn) NoteAt(_ int, text string)              { d.put(text) }
func (d drawn) VerdictColumn() string                  { return "VERDICT" }
func (d drawn) RootVerdict(v judgement.Verdict) string { return "<" + v.Classification + ">" }
func (d drawn) HeadedTable(_ int, rows [][]string) {
	for _, row := range rows {
		d.put(strings.Join(row, "|"))
	}
}
func (d drawn) Table(indent int, rows [][]string) { d.HeadedTable(indent, rows) }

// TestDraw checks what the section says of machines with little in it.
func TestDraw(t *testing.T) {
	draw := func(report *hostreport.Report, v *judgement.Report) string {
		d := drawn{text: &strings.Builder{}}
		Subject{}.Draw(report, v, nil, d)
		return d.text.String()
	}
	if got := draw(&hostreport.Report{RefusedCAs: []trustreport.RefusedCAs{{Path: "/r", Count: 2, Note: "n"}}}, nil); !strings.Contains(got, "(none found)") ||
		!strings.Contains(got, "/r:|2 (n)") || strings.Contains(got, "STORE|KIND") {
		t.Errorf("no stores:\n%s", got)
	}

	// Roots that fail only for being quantum-vulnerable are counted; one that
	// no rule covers is listed.
	v := &judgement.Report{}
	roots := []trustreport.Root{}
	for _, name := range []string{"a", "b", "c"} {
		roots = append(roots, trustreport.Root{Subject: "CN=" + name, SHA256Fingerprint: name, Source: trustreport.SourceDistribution})
	}
	v.Add(trustreport.PartTrustedRoot, "a", judgement.Because(judgement.NonCompliant, judgement.RootKeyReason))
	v.Add(trustreport.PartTrustedRoot, "b", judgement.Because(judgement.NonCompliant, judgement.RootKeyReason))
	store := trustreport.Store{Kind: trustreport.StoreSystem, Path: "/s", Roots: roots}
	const count = "2 root certificates from the distribution have quantum-vulnerable keys"
	got := draw(&hostreport.Report{TrustStores: []trustreport.Store{store}}, v)
	if !strings.Contains(got, count) || strings.Contains(got, "Non-compliant root certificates") {
		t.Errorf("counted only:\n%s", got)
	}
	v.Add(trustreport.PartTrustedRoot, "c", judgement.Verdict{Classification: judgement.NotCovered})
	got = draw(&hostreport.Report{TrustStores: []trustreport.Store{store}}, v)
	if !strings.Contains(got, "Non-compliant root certificates") || !strings.Contains(got, "\nCN=c|") || strings.Contains(got, "\nCN=a|") || strings.Count(got, count) != 1 {
		t.Errorf("one not covered:\n%s", got)
	}
	if got := systemStoreName([]trustreport.Store{store, store}); got != "the system store" {
		t.Errorf("two system stores: %q", got)
	}
	if got := upperFirst(""); got != "" {
		t.Errorf("nothing: %q", got)
	}
}
