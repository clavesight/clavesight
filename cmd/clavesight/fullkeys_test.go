package main

// The keys and certificates of two made-up machines, under each built-in
// policy, compared with stored copies as in fullreport_test.go (which says how
// to write them again). The strict policy refuses classical keys, and then a
// machine's many roots and publishers' keys are counted instead of listed: only
// here is that seen in a whole report.

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/signingreport"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
	"github.com/clavesight/clavesight/internal/judge"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/render/cbom"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/subject/list"
)

var (
	keysFrom  = time.Date(2020, 1, 2, 0, 0, 0, 0, time.UTC)
	keysUntil = time.Date(2040, 1, 2, 0, 0, 0, 0, time.UTC)
	keysPast  = time.Date(2021, 1, 2, 0, 0, 0, 0, time.UTC)

	keyRSA1024 = certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 1024}
	keyRSA4096 = certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 4096}
	keyP256    = certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 256, Curve: "P-256"}
	keyMLDSA   = certinfo.PublicKeyReport{Algorithm: "ML-DSA-65"}
)

// fingerprint is a made-up SHA-256 fingerprint starting with the digits given.
func fingerprint(start string) string { return start + strings.Repeat("0", 64-len(start)) }

// imageLayer is where an image has its files.
const imageLayer = "/var/lib/docker/overlay2/base/diff"

// trustedRoot is a root CA certificate of a trust store.
func trustedRoot(name, id string, key certinfo.PublicKeyReport, source string) trustreport.Root {
	return trustreport.Root{Subject: name, SHA256Fingerprint: fingerprint(id), NotBefore: keysFrom, NotAfter: keysUntil, SignatureAlgorithm: "SHA256-RSA", PublicKey: key, Source: source}
}

// certificateFile is a certificate found in a file, not self-signed.
func certificateFile(path, name, id string, key certinfo.PublicKeyReport, signature string) certreport.CertificateFile {
	return certreport.CertificateFile{Path: path, Owner: "machine", Format: "PEM", Subject: name, Issuer: "CN=Issuer", NotBefore: keysFrom, NotAfter: keysUntil,
		SHA256Fingerprint: fingerprint(id), PublicKey: &key, SignatureAlgorithm: signature}
}

// rootFile is a root CA certificate found in a file.
func rootFile(path, name, id string, key certinfo.PublicKeyReport) certreport.CertificateFile {
	c := certificateFile(path, name, id, key, "SHA256-RSA")
	c.Issuer, c.SelfSigned, c.CA = name, true, true
	return c
}

func inStore(c certreport.CertificateFile, store string) certreport.CertificateFile {
	c.Store = store
	return c
}

// linuxKeys is a machine with every kind of key a Linux machine can hold.
func linuxKeys() *hostreport.Report {
	r := emptyHost()
	r.Machine.OS = "linux"

	// Two roots of the distribution's, which are counted; one of them is in
	// two stores. One that is also added locally, so it is named. A weak one,
	// one with a post-quantum key, and one with no name.
	shared := trustedRoot("CN=Root One", "a1", keyRSA4096, trustreport.SourceDistribution)
	both := trustedRoot("CN=Added Too", "a3", keyRSA4096, trustreport.SourceDistribution)
	added := both
	added.Source, added.AddedFrom = trustreport.SourceAddedLocally, "/anchors/too.pem"
	unnamed := trustedRoot("", "a6", keyP256, trustreport.SourceAddedLocally)
	unnamed.AddedFrom = "/anchors/unnamed.pem"
	unnamed.NotACA, unnamed.TrustedFor, unnamed.Limits = true, []string{"servers", "mail"}, []string{"until 2027"}
	r.TrustStores = []trustreport.Store{
		{Kind: "system", Path: "/etc/ssl/ca.pem", Note: "read in full", AddedLocally: 1, Roots: []trustreport.Root{shared, trustedRoot("CN=Root Two", "a2", keyP256, trustreport.SourceDistribution), both,
			trustedRoot("CN=Weak Root", "a4", keyRSA1024, trustreport.SourceDistribution), trustedRoot("CN=New Root", "a5", keyMLDSA, trustreport.SourceDistribution), unnamed}},
		{Kind: "java", Path: "/opt/jdk/cacerts", Note: "read in full", Roots: []trustreport.Root{shared, added}}}

	// An image with one root that the machine has and one more, and a container with a root
	// that was added there.
	private := trustedRoot("CN=Private Root", "a8", keyRSA4096, trustreport.SourceAddedLocally)
	private.AddedFrom = "/anchors/private.crt"
	r.ContainerRoots = []trustreport.Root{trustedRoot("CN=Root Three", "a7", keyP256, trustreport.SourceDistribution), private}
	r.ContainerTrustStores = []trustreport.InContainers{
		{Path: imageLayer + "/etc/ssl/certs/ca-certificates.crt", Roots: []string{fingerprint("a1"), fingerprint("a7")}, AddedLocally: []trustreport.AddedRoot{}, ExpiredLeftOut: 1},
		{Path: imageLayer + "/usr/lib/python3/site-packages/certifi/cacert.pem", CarriedByProgram: true, Roots: []string{fingerprint("a1"), fingerprint("a7")}, AddedLocally: []trustreport.AddedRoot{}},
		{Path: "/etc/ssl/certs/ca-certificates.crt", Container: "Docker container web", Roots: []string{fingerprint("a1"), fingerprint("a8")},
			AddedLocally: []trustreport.AddedRoot{{SHA256Fingerprint: fingerprint("a8"), AddedFrom: private.AddedFrom}}}}
	r.ReadinessFacts = &hostreport.ReadinessFacts{Files: []hostreport.FileUse{}, Images: []hostreport.ContainerImage{{Name: "Docker image base:1", Layers: []string{imageLayer}}}}

	// A certificate with every kind of issuer; one that expired, though its
	// issuer is the same; one with no name; a self-signed one.
	links := []certreport.Link{
		{Subject: "CN=Issuing", SHA256Fingerprint: fingerprint("b2"), PublicKey: keyRSA1024, SignatureAlgorithm: "SHA1-RSA", NotBefore: keysFrom, NotAfter: keysUntil},
		{Subject: "", SHA256Fingerprint: fingerprint("b3"), PublicKey: keyP256, SignatureAlgorithm: "SHA256-RSA", NotBefore: keysFrom, NotAfter: keysUntil},
		{Subject: "CN=Root One", SHA256Fingerprint: fingerprint("a1"), Root: true, PublicKey: keyRSA4096, SignatureAlgorithm: "SHA256-RSA", NotBefore: keysFrom, NotAfter: keysUntil}}
	machine := func(name, id string, key certinfo.PublicKeyReport, chain []certreport.Link) certreport.MachineCertificate {
		return certreport.MachineCertificate{Store: "/etc/ssl/" + id + ".pem", Owner: "machine", Subject: name, Issuer: "CN=Issuing", NotBefore: keysFrom, NotAfter: keysUntil, SHA256Fingerprint: fingerprint(id),
			PublicKey: key, SignatureAlgorithm: "SHA1-RSA", IssuerKey: &keyRSA1024, Chain: chain, ChainComplete: len(chain) == 3, KeyLocation: "/etc/ssl/" + id + ".key"}
	}
	old := machine("CN=old.example", "b4", keyRSA1024, links)
	old.NotAfter, old.Expired = keysPast, true
	alone := machine("CN=self.example", "b6", keyP256, nil)
	alone.Issuer, alone.SelfSigned, alone.IssuerKey = alone.Subject, true, nil
	hostOnly := machine("", "b7", keyP256, links[:1])
	hostOnly.DNSNames = []string{"hostonly.example"}
	r.Certificates = []certreport.MachineCertificate{hostOnly, machine("CN=web.example", "b1", keyP256, links), old, machine("", "b5", keyMLDSA, links[:2]), alone}

	// Roots in files are counted when there are several (one here is in two
	// files). A weak one is named.
	expired := certificateFile("/srv/expired.crt", "CN=Expired", "c7", keyRSA1024, "MD5-RSA")
	expired.NotAfter, expired.Expired = keysPast, true
	issuing := certificateFile("/srv/issuing.crt", "CN=Issuing", "c5", keyRSA4096, "SHA1-RSA")
	issuing.CA = true
	selfSigned := certificateFile("/srv/self.crt", "CN=Self,O=Example", "c8", keyRSA1024, "MD5-RSA")
	selfSigned.SelfSigned = true
	noKey := certificateFile("/srv/nokey.crt", "CN=No key read", "c9", keyP256, "SHA256-RSA")
	noKey.PublicKey = nil
	r.CertificateFiles = []certreport.CertificateFile{
		rootFile("/srv/one.crt", "CN=File Root One", "c1", keyRSA4096), rootFile("/srv/copy.crt", "CN=File Root One", "c1", keyRSA4096), rootFile("/srv/two.crt", "CN=File Root Two", "c2", keyP256),
		rootFile("/srv/weak.crt", "CN=File Weak Root", "c3", keyRSA1024), issuing, certificateFile("/srv/leaf.crt", "", "c6", keyP256, "SHA256-RSA"), expired, selfSigned, noKey,
		certificateFile("/srv/pq.crt", "CN=PQ", "ca", keyMLDSA, "ML-DSA-65")}
	r.KeyFiles = []certreport.KeyFile{
		{Path: "/srv/leaf.key", Owner: "machine", Format: "PEM", Algorithm: "ECDSA", Bits: 256, Curve: "P-256", Encrypted: scalar.No},
		{Path: "/home/ann/.ssh/id_rsa", Owner: "user ann", Format: "OpenSSH", Algorithm: "RSA", Bits: 4096, SSHType: "ssh-rsa", Encrypted: scalar.Yes}}

	// Package-signing keys: rpm's are counted (one is in two keyrings), apt's
	// only one is named. A version 6 key's ID is the first digits of its
	// fingerprint, an older one's the last.
	one := []signingreport.KeySource{{File: "/keys/one"}}
	key := func(manager, name, id string, public certinfo.PublicKeyReport, sources []signingreport.KeySource) signingreport.Key {
		return signingreport.Key{Manager: manager, Name: name, Fingerprint: id, Algorithm: public.Algorithm, Bits: public.Bits, Curve: public.Curve, TrustedBy: sources}
	}
	v4 := "0123456789ABCDEF01234567FEDCBA9876543210"
	noRepository, partlyRead := key("dpkg", "", "", keyRSA1024, one), key("dpkg", "Partly read", "ABCD", keyRSA4096, nil)
	partlyRead.NotRead = "one subkey is damaged"
	r.SigningKeys = []signingreport.Key{
		key("rpm", "Example Linux", v4, keyRSA4096, []signingreport.KeySource{{File: "/keys/base", Repositories: []string{"base"}}}),
		key("rpm", "Example Linux", v4, keyRSA4096, []signingreport.KeySource{{File: "/keys/copy", AllRepositories: true, Repositories: []string{"extra", "updates"}}}),
		key("rpm", "Version 6", strings.ToUpper(fingerprint("ABCDEF0123456789")[:63]+"F"), keyP256, []signingreport.KeySource{{File: "/keys/all", AllRepositories: true}}),
		key("rpm", "Weak", "1123456789ABCDEF01234567FEDCBA9876543210", keyRSA1024, one),
		key("apt", "The only one", "2123456789ABCDEF01234567FEDCBA9876543210", keyRSA4096, one),
		noRepository, partlyRead,
		{Manager: "pkg", Fingerprint: strings.ToLower(fingerprint("fedcba9876543210")), NotRead: "pkg keeps only its fingerprint", TrustedBy: one}}

	r.SecureBoot = &signingreport.SecureBoot{State: "on", RefusedCertificates: 2, Keys: []signingreport.SecureBootKey{
		{Variable: "KEK", Kind: "RSA-2048", SHA256Fingerprint: fingerprint("e1"), PublicKey: &certinfo.PublicKeyReport{Algorithm: "RSA", Bits: 2048}},
		{Variable: "db", Kind: "X.509 certificate", Subject: "O=Maker", SHA256Fingerprint: fingerprint("e2"), NotAfter: keysUntil, PublicKey: &keyRSA4096, SignatureAlgorithm: "SHA256-RSA"},
		{Variable: "db", Kind: "X.509 certificate", Subject: "CN=No key", SHA256Fingerprint: fingerprint("e3")}}}
	r.KernelKeys = &signingreport.KernelKeys{Kernel: "6.1.0", ModuleSignatures: "not required", Hash: "SHA-1",
		Keys: []signingreport.KernelKey{{Keyring: ".builtin_trusted_keys", Name: "Size not shown", Algorithm: "RSA"}, {Keyring: ".machine", Name: "Small", Algorithm: "RSA", Bits: 1024}}}
	return r
}

// windowsKeys is a Windows machine: one root of its own list, so there is
// nothing to count, and roots from a domain.
func windowsKeys() *hostreport.Report {
	r := emptyHost()
	r.Machine.OS = "windows"
	policyRoot, domainRoot := trustedRoot("CN=Policy Root", "a2", keyRSA4096, trustreport.SourceGroupPolicy), trustedRoot("CN=Domain Root", "a3", keyP256, trustreport.SourceActiveDirectory)
	r.TrustStores = []trustreport.Store{{Kind: "system", Path: `LocalMachine\Root`, AddedLocally: 2, Roots: []trustreport.Root{trustedRoot("CN=Only Root", "a1", keyRSA4096, trustreport.SourceDistribution), policyRoot, domainRoot}},
		{Kind: "java", Path: `C:\jdk\cacerts`, NotInSystemStore: 1, Roots: []trustreport.Root{trustedRoot("CN=Only Root", "a1", keyRSA4096, trustreport.SourceDistribution)}, MissingAddedLocally: []trustreport.MissingRoot{{Subject: policyRoot.Subject, SHA256Fingerprint: policyRoot.SHA256Fingerprint}}}}
	r.CertificateFiles = []certreport.CertificateFile{rootFile(`C:\one.crt`, "CN=File Root One", "c1", keyRSA4096), rootFile(`C:\copy.crt`, "CN=File Root One", "c1", keyRSA4096)}
	expired := inStore(certificateFile("ab12", "CN=Expired", "c5", keyRSA1024, "SHA1-RSA"), `LocalMachine\CA`)
	expired.NotAfter, expired.Expired, expired.PrivateKey = keysPast, true, "in the store"
	r.StoreCertificates = []certreport.CertificateFile{
		inStore(rootFile("cd34", "CN=Store Root One", "c2", keyRSA4096), `LocalMachine\AuthRoot`), inStore(rootFile("ef56", "CN=Store Root Two", "c3", keyP256), `LocalMachine\AuthRoot`), expired}
	r.UnsignedRepositories = []string{"example"}
	r.SecureBoot = &signingreport.SecureBoot{State: "off", RefusedHashes: 7}
	return r
}

func TestFullKeys(t *testing.T) {
	for name, machine := range map[string]func() *hostreport.Report{"linux": linuxKeys, "windows": windowsKeys} {
		for _, use := range []string{policy.Standard, policy.Strict} {
			compareUnderPolicy(t, fmt.Sprintf("keys-%s-%s.txt", name, use), machine(), use)
		}
	}
}

// compareUnderPolicy judges a machine with a built-in policy, and compares its
// text, verdicts and CBOM with one stored copy.
func compareUnderPolicy(t *testing.T, copyName string, report *hostreport.Report, use string) {
	t.Helper()
	report.PQReadiness = readiness.Assess(list.All(), report)
	judge.Host(list.All(), policy.BuiltIn(use, list.All()), report)
	var text bytes.Buffer
	if err := output.WriteHostText(list.All(), &text, report); err != nil {
		t.Fatal(err)
	}
	parts := []string{text.String(), "=== VERDICTS ===", indented(t, report.Verdicts)}
	if use == policy.Standard { // the CBOM does not depend on the policy
		parts = append(parts, "=== CBOM ===", indented(t, cbom.BuildHost(list.All(), report)))
	}
	compareWithCopy(t, copyName, strings.Join(parts, "\n"))
}
