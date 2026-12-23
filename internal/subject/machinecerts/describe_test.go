package machinecerts

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/scan/host/certificates"
	"github.com/clavesight/clavesight/internal/subject"
)

var serial int64

// issue makes a certificate for key, signed by the issuer with its key; with
// no issuer it signs itself. change may alter it first.
func issue(t *testing.T, name string, key *ecdsa.PrivateKey, issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey, change func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	serial++
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Unix(1e9, 0), NotAfter: time.Unix(4e9, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	if change != nil {
		change(template)
	}
	if issuer == nil {
		issuer, issuerKey = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	made, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return made
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// names gives a chain as "a b c".
func names(links []certreport.Link) string {
	list := []string{}
	for _, link := range links {
		list = append(list, certinfo.ShortName(link.Subject))
	}
	return strings.Join(list, " ")
}

// TestFollowChain follows chains through pools of certificates in which more
// than one could be the next.
func TestFollowChain(t *testing.T) {
	oldKey, rootKey, middleKey, leafKey, otherKey := newKey(t), newKey(t), newKey(t), newKey(t), newKey(t)
	old := issue(t, "old", oldKey, nil, nil, nil)
	root := issue(t, "root", rootKey, nil, nil, nil)
	crossed := issue(t, "root", rootKey, old, oldKey, nil) // the same CA, signed by the older one
	middle := issue(t, "middle", middleKey, root, rootKey, nil)
	leaf := issue(t, "leaf", leafKey, middle, middleKey, func(c *x509.Certificate) { c.IsCA = false })
	impostor := issue(t, "middle", otherKey, nil, nil, nil) // the name only: its key identifier differs
	// Without key identifiers only the name and the signature tell.
	plain := func(c *x509.Certificate) { c.SubjectKeyId, c.AuthorityKeyId = nil, nil }
	bare := func(c *x509.Certificate) *x509.Certificate { copied := *c; plain(&copied); return &copied }
	// Two CAs that signed each other, with no root.
	aKey, bKey := newKey(t), newKey(t)
	aSelf, bSelf := issue(t, "a", aKey, nil, nil, nil), issue(t, "b", bKey, nil, nil, nil)
	a, b := issue(t, "a", aKey, bSelf, bKey, nil), issue(t, "b", bKey, aSelf, aKey, nil)

	for _, test := range []struct {
		name     string
		of       *x509.Certificate
		pool     []*x509.Certificate
		want     string
		complete bool
	}{
		{"to the root", leaf, []*x509.Certificate{old, leaf, root, middle}, "middle root", true},
		{"the root rather than its cross-signed copy", leaf, []*x509.Certificate{crossed, middle, root}, "middle root", true},
		{"the cross-signed copy, if there is no root", leaf, []*x509.Certificate{middle, crossed, old}, "middle root old", true},
		{"and the older CA is gone", leaf, []*x509.Certificate{middle, crossed}, "middle root", false},
		{"another of the same name", leaf, []*x509.Certificate{impostor}, "", false},
		{"told apart by the signature", bare(leaf), []*x509.Certificate{bare(impostor), bare(middle)}, "middle", false},
		{"signed by each other", a, []*x509.Certificate{a, b}, "b", false},
		{"nothing there", leaf, nil, "", false},
	} {
		links, complete := followChain(test.of, test.pool, false)
		if names(links) != test.want || complete != test.complete {
			t.Errorf("%s: %q complete %v, want %q %v", test.name, names(links), complete, test.want, test.complete)
		}
	}
	if links, complete := followChain(root, []*x509.Certificate{old}, true); links == nil || len(links) != 0 || !complete {
		t.Errorf("self-signed: %v %v", links, complete)
	}

	// Where no signature can be checked (Go refuses SHA-1), the name and
	// identifier decide, and here too the root comes first.
	unchecked := *leaf
	unchecked.SignatureAlgorithm = x509.SHA1WithRSA
	if got := findIssuer(&unchecked, []*x509.Certificate{old, middle}); got != middle {
		t.Errorf("by name: %v", got)
	}
	unchecked = *middle
	unchecked.SignatureAlgorithm = x509.SHA1WithRSA
	if got := findIssuer(&unchecked, []*x509.Certificate{crossed, root, crossed}); got != root {
		t.Errorf("by name, not the root: %v", got)
	}

	// Self-signed: by name, and by identifier where it has both.
	for _, c := range []struct {
		of   *x509.Certificate
		want bool
	}{{root, true}, {bare(root), true}, {crossed, false}, {leaf, false}} {
		if got := IsSelfSigned(c.of); got != c.want {
			t.Errorf("%s self-signed: %v", c.of.Subject, got)
		}
	}
	reissued := *root // one name, signed with the CA's earlier key
	reissued.AuthorityKeyId = []byte("earlier")
	if IsSelfSigned(&reissued) {
		t.Error("signed by an earlier key of the same CA: not self-signed")
	}
}

// TestDescribeCertificates checks the entries made: the services with their signs,
// one entry for each place, and the issuer's key.
func TestDescribeCertificates(t *testing.T) {
	rootKey, leafKey := newKey(t), newKey(t)
	root := issue(t, "root", rootKey, nil, nil, nil)
	leaf := issue(t, "leaf", leafKey, root, rootKey, nil)
	own := certificates.Own{Store: "/a", Owner: "machine", Certificate: leaf, Services: []certificates.ServiceUse{
		{Service: "nginx", Config: "/etc/nginx.conf", Host: "www", Programs: []string{"nginx"}}, {Service: "IIS", Port: 443}}}
	second, issuer := own, own
	second.Store, second.Services = "/b", nil
	issuer.Certificate, issuer.Services = root, nil // the machine holds its CA: it serves as the issuer
	described, signs := DescribeIn(&certificates.Result{Certificates: []certificates.Own{own, own, second, issuer}}, time.Unix(2e9, 0), "web")
	if len(described) != 3 || len(signs) != 3 {
		t.Fatalf("%d entries, %d signs", len(described), len(signs))
	}
	first := described[0]
	if !reflect.DeepEqual(first.UsedBy, []certreport.Service{{Service: "nginx", Config: "/etc/nginx.conf", Host: "www"}, {Service: "IIS"}}) ||
		!reflect.DeepEqual(signs[0], []serviceSigns{{programs: []string{"nginx"}}, {port: 443}}) || len(signs[1]) != 0 {
		t.Errorf("services: %+v, signs %+v", first.UsedBy, signs)
	}
	if first.Container != "web" || !first.ChainComplete || first.IssuerKey == nil || first.IssuerKey.Text() != certinfo.DescribePublicKey(root).Text() || first.Expired {
		t.Errorf("entry: %+v", first)
	}
	if described[1].Store != "/b" || described[2].IssuerKey != nil || !described[2].SelfSigned {
		t.Errorf("the others: %+v", described[1:])
	}
	if none, _ := DescribeIn(&certificates.Result{}, time.Now(), ""); none == nil {
		t.Error("no certificates: want an empty list, as the results file has")
	}
	if got := (Subject{}).Paths(&hostreport.Report{Certificates: described}); !reflect.DeepEqual(got, []string{"/a", "/b", "/a"}) {
		t.Errorf("paths: %q", got)
	}
}

// TestCertificateUses: each use in words, and one nobody knows as its number.
func TestCertificateUses(t *testing.T) {
	c := &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageIPSECTunnel, 99}}
	for _, oid := range []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 67, 1, 1}, {1, 3, 6, 1, 4, 1, 311, 54, 1, 2}, {1, 2, 3}} {
		c.UnknownExtKeyUsage = append(c.UnknownExtKeyUsage, oid)
	}
	want := "[server authentication IPsec tunnel usage 99 BitLocker drive encryption remote desktop 1.2.3]"
	if got := fmt.Sprint(certificateUses(c)); got != want {
		t.Errorf("got %s", got)
	}
	// Every use this version of Go knows has a name (they are numbered from 0).
	for usage := x509.ExtKeyUsageAny; usage <= x509.ExtKeyUsageMicrosoftKernelCodeSigning; usage++ {
		if useNames[usage] == "" {
			t.Errorf("usage %d has no name", usage)
		}
	}
}

// TestAnswerWords checks the answer for keys that are refused or not known.
func TestAnswerWords(t *testing.T) {
	key := func(algorithm string) certinfo.PublicKeyReport { return certinfo.PublicKeyReport{Algorithm: algorithm} }
	entry := func(algorithm, signature string) certreport.MachineCertificate {
		return certreport.MachineCertificate{PublicKey: key(algorithm), SignatureAlgorithm: signature, ChainComplete: true}
	}
	for _, test := range []struct {
		name         string
		c            certreport.MachineCertificate
		trust        judgement.Trust
		answer, says string
	}{
		{"all known", entry("ML-DSA-65", "ML-DSA-65"), judgement.Trust{}, hostreport.ReadyYes, "key ML-DSA-65 post-quantum"},
		{"a key not known", entry("Tomorrow-1", "ML-DSA-65"), judgement.Trust{}, hostreport.ReadyPartly, "key Tomorrow-1 not recognised"},
		{"neither known", entry("Tomorrow-1", "Tomorrow-1"), judgement.Trust{}, hostreport.ReadyUnknown, "signature Tomorrow-1 not recognised"},
		{"one not known, one classical", entry("Tomorrow-1", "SHA256-RSA"), judgement.Trust{}, hostreport.ReadyNo, "classical"},
	} {
		answer, why := postQuantumAnswer(test.trust, test.c)
		if answer != test.answer || !strings.Contains(why, test.says) {
			t.Errorf("%s: %q (%s), want %q", test.name, answer, why, test.answer)
		}
	}
}

// TestBestUse: the strongest use of a certificate's services, in any order.
func TestBestUse(t *testing.T) {
	const listening, running, notSeen = hostreport.UseListening, hostreport.UseRunning, hostreport.UseNotSeen
	for _, test := range []struct {
		uses []string
		want string
	}{{nil, ""}, {[]string{""}, ""}, {[]string{notSeen, "", running, notSeen}, running}, {[]string{running, listening}, listening}, {[]string{"", notSeen}, notSeen}} {
		services := []certreport.Service{}
		for _, use := range test.uses {
			services = append(services, certreport.Service{Service: "s", Use: use})
		}
		if got := bestUse(services); got != test.want {
			t.Errorf("%q: %q, want %q", test.uses, got, test.want)
		}
	}
	parts := certificateParts([]certreport.MachineCertificate{{UsedBy: []certreport.Service{{Service: "b", Use: running}, {Service: "a"}, {Service: "b"}}}, {}})
	if len(parts) != 2 || fmt.Sprint(parts[0].Programs) != "[a b]" || parts[0].Use != running || parts[1].Programs != nil {
		t.Errorf("parts: %+v", parts)
	}
	if !isProgram(`C:/nginx/nginx.exe`, []string{"nginx"}) || isProgram("/opt/mynginx", []string{"nginx"}) {
		t.Error("isProgram")
	}
}

// TestCollect reads a machine's files, as a scan does.
func TestCollect(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows' certificates are in its registry")
	}
	root := t.TempDir()
	key := newKey(t)
	leaf := issue(t, "web", key, nil, nil, func(c *x509.Certificate) { c.IsCA = false })
	put := func(path string, text []byte) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, path), text, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("etc/ssl/certs/web.crt", asPEM(leaf.Raw))
	put("etc/ssl/certs/broken.crt", append(asPEM(leaf.Raw), asPEM([]byte("damaged"))...))
	put("etc/nginx/nginx.conf", []byte("http { server { listen 443 ssl; ssl_certificate /etc/ssl/certs/web.crt; } }\n"))
	report := &hostreport.Report{ScanStarted: time.Unix(5e9, 0)}
	work := subject.NewWorkspace()
	Subject{}.Collect(report, root, work)
	if len(report.Certificates) != 1 || !report.Certificates[0].Expired || len(report.Certificates[0].UsedBy) != 1 || report.Certificates[0].Container != "" {
		t.Errorf("certificates: %+v", report.Certificates)
	}
	if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "broken.crt") {
		t.Errorf("problems: %q", report.Problems)
	}
}

func asPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
