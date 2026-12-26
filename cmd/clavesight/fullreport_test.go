package main

// The reports of two made-up machines, and of a few real scans, compared with
// copies kept in testdata/reports. The machines have, between them, nearly
// every section of a host report, and in each the different things it can say: found or not, read or not, expired,
// revoked, left out. A line that goes missing or says something else is a
// difference here. If it is meant, write the copies again and read what
// changed in them before committing:
//
//	go test ./cmd/clavesight -run TestFull -update
//
// hostsubjects_test.go sees that each section reaches each kind of report;
// this sees that it says the right thing.

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/data/report/diskreport"
	"github.com/clavesight/clavesight/internal/data/report/gnutlsreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/kerberosreport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/signingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
	"github.com/clavesight/clavesight/internal/data/report/vpnreport"
	"github.com/clavesight/clavesight/internal/data/report/windowsreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/render/cbom"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/subject/list"
)

var update = flag.Bool("update", false, "write testdata/reports again")

// The time of the made-up scans, and two dates round it.
var (
	scanned = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	before  = scanned.AddDate(-2, 0, 0)
	after   = scanned.AddDate(3, 0, 0)
	expired = scanned.AddDate(0, -1, 0)
)

func rsaKey(bits int) certinfo.PublicKeyReport {
	return certinfo.PublicKeyReport{Algorithm: "RSA", Bits: scalar.Bits(bits)}
}

func algorithms(names ...string) []settingreport.Algorithm {
	list := []settingreport.Algorithm{}
	for _, name := range names {
		_, primitives, _ := tlsreport.GroupByName(name)
		if primitives == nil {
			primitives = sshreport.CipherPrimitives(name)
		}
		if primitives == nil {
			primitives = []string{name}
		}
		list = append(list, settingreport.Algorithm{Name: name, Primitives: primitives})
	}
	return list
}

// linuxMachine has the sections of a Linux machine.
func linuxMachine() *hostreport.Report {
	r := &hostreport.Report{Mode: "host", ScanStarted: scanned, PackageManager: "rpm", FIPSMode: scalar.No,
		Machine: hostreport.Machine{HostName: "linux.example", OS: "linux", OSName: "Example Linux 10", Architecture: "amd64", Addresses: []string{"192.0.2.10"}},
		Running: &hostreport.RunningPrograms{Complete: true}}

	aes, aesPrimitives := diskreport.CipherName("aes-xts-plain64", 512)
	r.DiskEncryption = &diskreport.Encryption{DisksNotReadable: 2, Volumes: []diskreport.Volume{
		{Device: "/dev/sda3", MappedAs: "root", Format: "LUKS2", Cipher: "aes-xts-plain64", KeyBits: 512, Algorithm: aes, Primitives: aesPrimitives, Unlock: []diskreport.UnlockMethod{
			{Type: "passphrase", PublicKey: scalar.No}, {Type: "tpm2", Detail: "bound to PCR 7", PublicKey: scalar.Yes, Primitives: []string{"P-256"}}, {Type: "token", PublicKey: scalar.Unknown}}},
		{Device: "/dev/sdb1", Format: "LUKS1", Unread: "its header is damaged"},
	}}
	r.TPM = &diskreport.TPM{Version: "2.0", Manufacturer: "EXMP", Model: "Model 1", Firmware: "7.2"}

	r.CryptoPolicy = &cryptopolicyreport.Policy{Name: "DEFAULT", Base: "DEFAULT", SubPolicies: []string{"NO-SHA1"}, Files: []string{"/etc/crypto-policies/state/current"},
		TLSVersions: []settingreport.Algorithm{{Name: "TLS 1.2", Primitives: []string{"TLS-1.2"}}, {Name: "TLS 1.3", Primitives: []string{"TLS-1.3"}}},
		TLSGroups:   algorithms("X25519MLKEM768", "secp256r1"), TLSGroupsNote: "the first is used if OpenSSL has it",
		TLSSignatureSchemes:  []settingreport.Algorithm{{Name: "rsa_pss_rsae_sha256", Primitives: []string{"RSA", "PSS", "SHA-256"}}},
		SSHServerKeyExchange: []settingreport.Algorithm{{Name: "mlkem768x25519-sha256", Primitives: []string{"ML-KEM-768", "X25519"}}, {Name: "curve25519-sha256", Primitives: []string{"X25519"}}},
		SSHServerHostKeys:    []settingreport.Algorithm{{Name: "ssh-ed25519", Primitives: []string{"Ed25519"}}},
		GnuTLSGroups:         algorithms("X25519MLKEM768"), GnuTLSSet: true, NSSGroups: algorithms("secp384r1"), NSSSet: true,
		LibsshKeyExchange: []settingreport.Algorithm{}, LibsshSet: true, SSHClientKeyExchange: []settingreport.Algorithm{{Name: "curve25519-sha256", Primitives: []string{"X25519"}}}, SSHClientSet: true,
		KerberosTypes: []settingreport.Algorithm{{Name: "aes256-cts-hmac-sha384-192", Primitives: []string{"AES-256", "HMAC-SHA-384"}}, {Name: "aes128-cts-hmac-sha1-96", Primitives: []string{"AES-128", "HMAC-SHA-1"}}}, KerberosSet: true}

	ed25519 := settingreport.Algorithm{Name: "ssh-ed25519", Primitives: []string{"Ed25519"}}
	oldRSA := settingreport.Algorithm{Name: "ssh-rsa", Primitives: []string{"RSA-1024"}}
	authority := opensshreport.AuthorityKey{File: "/etc/ssh/ca.pub", Type: "ssh-ed25519", Kind: "Ed25519", Bits: 256, SHA256Fingerprint: "SHA256:ca", Comment: "the CA", Algorithm: ed25519}
	hosts := authority
	hosts.File, hosts.Hosts = "/etc/ssh/ssh_known_hosts", "*.example"
	r.SSHServers = []opensshreport.Server{{Software: "OpenSSH", Path: "/etc/ssh/sshd_config", Files: []string{"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/50.conf"}, Program: "/usr/sbin/sshd", Version: "10.2",
		KexSetting: "+mlkem768x25519-sha256", KexSetIn: "/etc/ssh/sshd_config.d/50.conf",
		KeyExchange:              []settingreport.Algorithm{{Name: "mlkem768x25519-sha256", Primitives: []string{"ML-KEM-768", "X25519"}}, {Name: "curve25519-sha256", Primitives: []string{"X25519"}}},
		HostKeyAlgorithmsSetting: "ssh-ed25519,ssh-rsa", HostKeyAlgorithmsSetIn: "/etc/ssh/sshd_config", HostKeyAlgorithms: []settingreport.Algorithm{ed25519, oldRSA},
		CiphersSetting: "aes256-ctr,3des-cbc", CiphersSetIn: "/etc/ssh/sshd_config", Ciphers: algorithms("aes256-ctr", "3des-cbc"),
		HostKeys: []opensshreport.HostKey{
			{Path: "/etc/ssh/ssh_host_ed25519_key", Type: "ssh-ed25519", Kind: "Ed25519", Bits: 256, SHA256Fingerprint: "SHA256:aa", Algorithm: ed25519},
			{Path: "/etc/ssh/ssh_host_rsa_key", Type: "ssh-rsa", Kind: "RSA", Bits: 1024, SHA256Fingerprint: "SHA256:bb", Algorithm: oldRSA, NotOffered: true},
			{Path: "/etc/ssh/ssh_host_ecdsa_key", Note: "there is no such file"}},
		UserCAKeys: []opensshreport.AuthorityKey{authority, {File: "/etc/ssh/other_ca.pub", Note: "could not be read"}},
		HostCertificates: []opensshreport.HostCertificate{
			{Path: "/etc/ssh/ssh_host_ed25519_key-cert.pub", Type: "ssh-ed25519-cert-v01@openssh.com", Key: ed25519, KeyKind: "Ed25519", Bits: 256, KeyID: "linux", Serial: 7, Principals: []string{"linux.example"},
				ValidAfter: "2024-06-01", ValidBefore: "2026-05-01", Expired: true, Authority: ed25519, AuthorityKind: "Ed25519", AuthorityBits: 256, AuthoritySHA256: "SHA256:ca"},
			{Path: "/etc/ssh/gone-cert.pub", Note: "there is no such file"}},
		AuthorizedKeys: &opensshreport.AuthorizedKeys{Files: ".ssh/authorized_keys", Command: "/usr/bin/keys %u", Users: 2, Keys: 3, NotRead: 1,
			Kinds:       []opensshreport.AuthorizedKeyKind{{Key: "Ed25519", Algorithm: "Ed25519", Bits: 256, Count: 2}, {Key: "RSA 1024 bits", Algorithm: "RSA", Bits: 1024, Count: 1}},
			UserKeys:    []opensshreport.UserKey{{User: "ann", File: "/home/ann/.ssh/authorized_keys", Lines: []int{1, 3}, Key: "Ed25519", Algorithm: "Ed25519", Bits: 256}, {User: "ben", File: "/home/ben/.ssh/authorized_keys", Lines: []int{2}, Key: "RSA 1024 bits", Algorithm: "RSA", Bits: 1024}},
			Authorities: []opensshreport.AuthorizedAuthority{{User: "ann", File: "/home/ann/.ssh/authorized_keys", Line: 4, Key: "Ed25519", Algorithm: "Ed25519", Bits: 256}}},
	}, {Software: "Example sshd", Path: "/opt/sshd_config", Unreadable: "/opt/sshd_config"}}
	r.SSHClients = []opensshreport.Client{{Software: "OpenSSH", Path: "/etc/ssh/ssh_config", Files: []string{"/etc/ssh/ssh_config"}, Program: "/usr/bin/ssh", Version: "9.2",
		KeyExchange: []settingreport.Algorithm{{Name: "curve25519-sha256", Primitives: []string{"X25519"}}}, HostAuthorities: []opensshreport.AuthorityKey{hosts},
		Overrides: []opensshreport.ClientOverride{{File: "/etc/ssh/ssh_config", Condition: "Host old.example", Value: "diffie-hellman-group1-sha1"}}, UserIncludes: []string{"~/.ssh/more"}},
		{Software: "OpenSSH", Path: "/opt/ssh_config", Unreadable: "/opt/ssh_config"}}

	r.OpenSSLConfigs = []opensslreport.Config{
		{Path: "/etc/ssl/openssl.cnf", Libraries: []string{"/usr/lib64/libssl.so.3"}, UsesCryptoPolicy: true, Includes: []string{"/etc/ssl/more.cnf"}, Providers: []string{"default", "legacy"}, AutomaticProviders: []string{"oqs"}, Settings: []string{"MinProtocol = TLSv1.2", "Groups = X25519"}, DefaultSettings: []string{"Groups = X25519"},
			IncludedSettings: []opensslreport.IncludedSetting{{Setting: "Groups = X25519", Path: "/etc/ssl/more.cnf"}}},
		{Path: "/opt/app/openssl.cnf"}}
	r.RunningOpenSSLConfigs = []opensslreport.RunningConfig{
		{Path: "/srv/run.cnf", Programs: []string{"one", "two", "three", "four", "five"}, Read: true, UsesCryptoPolicy: true, Settings: []string{"Groups = X25519"}, DefaultSettings: []string{"Groups = X25519"}},
		{Path: "/srv/hidden.cnf", Programs: []string{"hidden"}}}
	r.GnuTLSConfig = &gnutlsreport.Config{Path: "/etc/gnutls/config", Programs: []string{}, Read: true, Settings: []string{"disabled-version = TLS1.0"}}
	r.RunningGnuTLSConfigs = []gnutlsreport.Config{
		{Path: "/srv/gnutls-off", Programs: []string{"exim4"}, Read: true, Settings: []string{"disabled-version = TLS1.3"}},
		{Path: "/srv/gnutls-on", Container: "Docker container mail", Programs: []string{"exim4"}, Read: true, Settings: []string{"default-priority-string = NORMAL:+GROUP-X25519-MLKEM768"}}}

	r.ServiceSettings = []servicereport.Setting{
		{Service: "nginx", Programs: []string{"nginx"}, File: "/etc/nginx/nginx.conf", Line: 3, Name: "ssl_protocols", Value: "TLSv1 TLSv1.2"},
		{Service: "nginx", Programs: []string{"nginx"}, File: "/etc/nginx/nginx.conf", Line: 4, Name: "ssl_ecdh_curve", Value: "secp384r1"},
		{Service: "Apache", Programs: []string{"httpd"}, File: "/etc/httpd/ssl.conf", Line: 9, Name: "sslprotocol", Value: "all -SSLv3"},
		{Service: "HAProxy", Programs: []string{"haproxy"}, File: "/etc/haproxy/haproxy.cfg", Line: 5, Name: "ssl-default-bind-curves", Value: "X25519MLKEM768:X25519"}}
	accepts := func(version string, group ...tlsreport.GroupReport) *tlsreport.Report {
		t := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: version, Supported: true, Primitives: []string{strings.ReplaceAll(version, " ", "-")}}}}
		t.KeyExchange.TLS13Groups = group
		return t
	}
	hybrid := tlsreport.GroupReport{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}
	r.ServiceCheck = &servicereport.Check{Services: []servicereport.Service{
		{Port: 443, Address: "127.0.0.1", Programs: []string{"nginx"}, Protocol: "tls", Service: "HTTPS (TLS)", TLS: accepts("TLS 1.3", hybrid), Sites: []servicereport.SiteResult{{Name: "old.example", TLS: accepts("TLS 1.2")}}, NamesSkipped: []string{"*.example"}},
		{Port: 8443, Address: "127.0.0.1", Programs: []string{"java"}, Application: "Tomcat", Container: "web", Service: "HTTPS (TLS)", TLS: accepts("TLS 1.2")},
		{Port: 3306, Address: "127.0.0.1", Programs: []string{"mysqld"}, NotChecked: "the server is MySQL"},
		{Port: 3307, Address: "127.0.0.1", Programs: []string{"mysqld"}, NotChecked: "the server is MySQL"},
		{Port: 500, Transport: "udp", Address: "127.0.0.1", Programs: []string{"charon"}, NotChecked: "UDP"}}}

	r.TrustStores = []trustreport.Store{{Kind: "system", Path: "/etc/ssl/certs/ca-certificates.crt", AlsoAt: []string{"/etc/pki/tls/cert.pem"}, Links: []string{"/etc/ssl/cert.pem"}, UsedBy: []string{"curl"}, Note: "read in full", AddedLocally: 1, ExpiredLeftOut: 2, NotSelfSignedLeftOut: 1,
		Roots: []trustreport.Root{
			{Subject: "CN=Example Root", SHA256Fingerprint: "a1", SubjectKeyID: "01", NotBefore: before, NotAfter: after, SignatureAlgorithm: "SHA256-RSA", PublicKey: rsaKey(4096), Source: trustreport.SourceDistribution, TrustedFor: []string{"servers"}, Limits: []string{"not after 2027"}},
			{Subject: "CN=Company Root", SHA256Fingerprint: "a2", NotBefore: before, NotAfter: after, SignatureAlgorithm: "SHA1-RSA", PublicKey: rsaKey(1024), Source: trustreport.SourceAddedLocally, AddedFrom: "/etc/pki/ca-trust/source/anchors/company.pem", NotACA: true, FriendlyName: "Company"}}},
		{Kind: "java", Path: "/opt/jdk/lib/security/cacerts", NotInSystemStore: 1, Roots: []trustreport.Root{{Subject: "CN=Java Only", SHA256Fingerprint: "a3", NotBefore: before, NotAfter: after, SignatureAlgorithm: "SHA256-RSA", PublicKey: rsaKey(2048), NotInSystemStore: true}},
			MissingAddedLocally: []trustreport.MissingRoot{{Subject: "CN=Company Root", SHA256Fingerprint: "a2", AddedIn: "company.pem"}}},
		{Kind: "nss", Path: "/etc/pki/nssdb", Note: "could not be read"}}
	r.RefusedCAs = []trustreport.RefusedCAs{{Path: "/etc/pki/ca-trust/source/blocklist", Count: 2}, {Path: "/etc/other", Note: "could not be read"}}

	p256 := certinfo.PublicKeyReport{Algorithm: "ECDSA", Bits: 256, Curve: "P-256"}
	r.Certificates = []certreport.MachineCertificate{
		{Store: "/etc/ssl/web.pem", Owner: "machine", Subject: "CN=web.example", Issuer: "CN=Example Issuing", FriendlyName: "Web", Uses: []string{"server"}, NotBefore: before, NotAfter: after, SHA256Fingerprint: "b1", DNSNames: []string{"web.example"}, PublicKey: p256, SignatureAlgorithm: "SHA256-RSA",
			Chain: []certreport.Link{{Subject: "CN=Example Issuing", SHA256Fingerprint: "b2", PublicKey: rsaKey(3072), SignatureAlgorithm: "SHA1-RSA", NotBefore: before, NotAfter: after}, {Subject: "CN=Example Root", SHA256Fingerprint: "a1", Root: true, PublicKey: rsaKey(1024), SignatureAlgorithm: "SHA256-RSA", NotBefore: before, NotAfter: after}}, ChainComplete: true,
			KeyLocation: "/etc/ssl/web.key", UsedBy: []certreport.Service{{Service: "nginx", Config: "/etc/nginx/nginx.conf", Use: hostreport.UseListening, Ports: []int{443, 8443}}, {Service: "Postfix", Config: "/etc/postfix/main.cf", Use: hostreport.UseNotSeen}}, PostQuantum: hostreport.ReadyNo, Why: "key ECDSA P-256 classical"},
		{Store: "/etc/ssl/old.pem", Owner: "machine", Container: "web", Subject: "CN=old.example", Issuer: "CN=old.example", NotBefore: before, NotAfter: expired, Expired: true, SelfSigned: true, SHA256Fingerprint: "b3", PublicKey: rsaKey(1024), SignatureAlgorithm: "SHA1-RSA", KeyLocation: "not found", PostQuantum: hostreport.ReadyNo, Why: "key RSA 1024 bits classical"},
		{Store: "/etc/ssl/alone.pem", Owner: "user ann", Subject: "CN=alone.example", Issuer: "CN=Unknown CA", NotBefore: before, NotAfter: after, SHA256Fingerprint: "b4", PublicKey: rsaKey(2048), SignatureAlgorithm: "SHA256-RSA", KeyLocation: "/home/ann/alone.key", KeyProvider: "PKCS #11", PostQuantum: hostreport.ReadyNo, Why: "key RSA 2048 bits classical"}}

	small, large := rsaKey(1024), rsaKey(4096)
	r.CertificateFiles = []certreport.CertificateFile{
		{Path: "/srv/root.crt", Owner: "machine", Format: "PEM", Subject: "CN=File Root", Issuer: "CN=File Root", NotBefore: before, NotAfter: after, SelfSigned: true, CA: true, SHA256Fingerprint: "c1", PublicKey: &large, SignatureAlgorithm: "SHA256-RSA"},
		{Path: "/srv/issuing.crt", Owner: "machine", Format: "DER", Subject: "CN=File Issuing", Issuer: "CN=File Root", NotBefore: before, NotAfter: after, CA: true, SHA256Fingerprint: "c2", PublicKey: &large, SignatureAlgorithm: "SHA1-RSA"},
		{Path: "/srv/leaf.crt", Owner: "user ann", Format: "PEM", Subject: "O=No common name", Issuer: "CN=File Issuing", NotBefore: before, NotAfter: after, SHA256Fingerprint: "c3", PublicKey: &small, SignatureAlgorithm: "MD5-RSA", PrivateKey: "in the same file"},
		{Path: "/srv/old.crt", Owner: "machine", Format: "PEM", Subject: "CN=Old", Issuer: "CN=File Issuing", NotBefore: before, NotAfter: expired, Expired: true, SHA256Fingerprint: "c4", PublicKey: &small, SignatureAlgorithm: "SHA1-RSA"},
		{Path: "/srv/locked.p12", Owner: "machine", Format: "PKCS #12", NotRead: "it needs a password"}}
	r.KeyFiles = []certreport.KeyFile{
		{Path: "/srv/leaf.key", Owner: "machine", Format: "PKCS #8", Algorithm: "RSA", Bits: 1024, SHA256Fingerprint: "d1", Encrypted: scalar.No},
		{Path: "/home/ann/.ssh/id_ed25519", Owner: "user ann", Format: "OpenSSH", Algorithm: "Ed25519", Bits: 256, SSHType: "ssh-ed25519", SHA256Fingerprint: "SHA256:d2", Encrypted: scalar.Yes, DescribedFrom: "/home/ann/.ssh/id_ed25519.pub"},
		{Path: "/srv/unknown.key", Owner: "machine", Format: "PKCS #8, encrypted", Algorithm: "not known (encrypted)", Encrypted: scalar.Yes},
		{Path: "/srv/noalgorithm.key", Owner: "machine", Format: "PEM", Encrypted: scalar.Unknown}}
	r.FilesLeftOut = []certreport.FilesLeftOut{{Reason: "in a trust store", Files: 140}, {Reason: "in containers", Files: 1}}

	source := []signingreport.KeySource{{File: "/etc/pki/rpm-gpg/KEY", Repositories: []string{"base", "updates"}}}
	r.SigningKeys = []signingreport.Key{
		{Manager: "rpm", Algorithm: "RSA", Bits: 4096, Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567", Name: "Example Linux", Created: before, Expires: after, TrustedBy: source},
		{Manager: "rpm", Algorithm: "Ed25519", Bits: 256, Fingerprint: "1123456789ABCDEF0123456789ABCDEF01234567", Name: "Example Linux", Subkey: true, TrustedBy: source},
		{Manager: "rpm", Algorithm: "DSA", Bits: 1024, Fingerprint: "2123456789ABCDEF0123456789ABCDEF01234567", Name: "Old key", Expires: expired, Expired: true, TrustedBy: []signingreport.KeySource{{File: "/etc/pki/rpm-gpg/OLD", AllRepositories: true}}},
		{Manager: "rpm", Algorithm: "RSA", Bits: 2048, Fingerprint: "3123456789ABCDEF0123456789ABCDEF01234567", Name: "Lost key", Revoked: true, TrustedBy: []signingreport.KeySource{{File: "/etc/pki/rpm-gpg/LOST"}}},
		{Manager: "rpm", NotRead: "not an OpenPGP file", TrustedBy: []signingreport.KeySource{{File: "/etc/pki/rpm-gpg/BAD"}}}}
	r.UnsignedRepositories = []string{"/etc/yum.repos.d/local.repo: local"}
	r.SecureBoot = &signingreport.SecureBoot{State: "on", Note: "read from the firmware", AllowedHashes: 1, RefusedHashes: 300, RefusedCertificates: 2, Keys: []signingreport.SecureBootKey{
		{Variable: "PK", Owner: "maker", Kind: "X.509 certificate", Subject: "CN=Maker PK", Issuer: "CN=Maker PK", NotBefore: before, NotAfter: expired, PastNotAfter: true, SHA256Fingerprint: "e1", PublicKey: &large, SignatureAlgorithm: "SHA256-RSA"},
		{Variable: "db", Kind: "X.509 certificate", Subject: "CN=Company Boot", Issuer: "CN=Company Root", NotBefore: before, NotAfter: after, SHA256Fingerprint: "e2", PublicKey: &small, SignatureAlgorithm: "SHA1-RSA"},
		{Variable: "db", Kind: "X.509 certificate", NotRead: "damaged"}}}
	r.KernelKeys = &signingreport.KernelKeys{Kernel: "6.12.0", ModuleSignatures: "required", RequiredBy: "Secure Boot", Hash: "SHA-512", Refused: 3, Note: "one keyring needs root",
		Keys: []signingreport.KernelKey{{Keyring: ".builtin_trusted_keys", Name: "Example kernel", KeyID: "f1", Algorithm: "RSA", Bits: 4096}, {Keyring: ".platform", Name: "Unknown", KeyID: "f2"}}}

	r.VPN = &vpnreport.Settings{NotRead: []string{"/etc/swanctl/conf.d: permission denied"},
		IPsec: []vpnreport.IPsecConnection{
			{Software: "strongSwan", Name: "office", File: "/etc/swanctl/swanctl.conf", IKEVersion: "IKEv2", Proposals: "aes256-sha384-ecp384-ke1_mlkem768", ProposalsSetIn: "/etc/swanctl/swanctl.conf", ESPProposals: []string{"aes256gcm16"}, KeyExchange: []ikereport.AlgorithmReport{ikereport.DescribeKeyExchange(20), ikereport.DescribeKeyExchange(36)}, PostQuantum: hostreport.ReadyYes, Why: "requires ML-KEM-768"},
			{Software: "Libreswan", Name: "branch", File: "/etc/ipsec.conf", IKEVersion: "IKEv1", AddsDefault: true, KeyExchange: []ikereport.AlgorithmReport{ikereport.DescribeKeyExchange(2)}, PostQuantum: hostreport.ReadyNo, Why: "IKEv1 has no ML-KEM"}},
		WireGuard: []vpnreport.WireGuardTunnel{
			{Name: "wg0", File: "/etc/wireguard/wg0.conf", Source: "wg-quick", Peers: 3, PeersWithPresharedKey: 1, PeersKeyElsewhere: 1, KeyExchange: []settingreport.Algorithm{{Name: "Curve25519", Primitives: []string{"X25519"}}}, PostQuantum: hostreport.ReadyNo, Why: "1 peer has no pre-shared key"},
			{Name: "wg1", File: "/etc/wireguard/wg1.conf", Source: "systemd-networkd", KeyExchange: []settingreport.Algorithm{{Name: "Curve25519", Primitives: []string{"X25519"}}}}}}
	r.VPNSoftware = []vpnreport.Program{{Name: "strongSwan", Version: "6.0.6", Program: "/usr/sbin/charon"}}
	// Libraries: used by a listening program, linked to only, not used, in a
	// container, and one replaced on disk while its old copy still runs.
	library := func(path, name, version string, mlkem bool) softwarereport.Library {
		l := softwarereport.Library{Name: name, UpstreamVersion: version, Path: path, Primitives: []string{}}
		if mlkem {
			l.Capabilities = []string{catalogue.MLKEM}
		}
		return l
	}
	linked := library("/usr/lib64/libgnutls.so.30", "GnuTLS", "3.8.9", false)
	linked.LinkedBy = []string{"/usr/bin/wget"}
	r.Libraries = []softwarereport.Library{library("/usr/lib64/libssl.so.3", "OpenSSL", "3.5.1", true), linked, library("/opt/old/libssl.so.1.1", "OpenSSL", "1.1.1k", false), library("/srv/web/usr/lib/libssl.so.3", "OpenSSL", "3.0.2", false)}
	r.ContainerFolders = []hostreport.ContainerFolder{{Folder: "/srv/web", Is: "Podman container web"}, {Folder: "/srv", Is: "Podman volume srv"}}
	r.ReadinessFacts = &hostreport.ReadinessFacts{
		Files:  []hostreport.FileUse{{Path: "/usr/lib64/libssl.so.3", Programs: []string{"nginx"}, Ports: []int{443}}},
		Images: []hostreport.ContainerImage{{Name: "Podman image web:1", Layers: []string{"/srv/web"}}, {Name: "Podman image empty:1", Layers: []string{"/srv/none"}}}}
	r.Running.Seen = 40
	r.Running.Replaced = []hostreport.ReplacedLibrary{
		{Path: "/usr/lib64/libssl.so.3.2", Programs: []string{"old-daemon"}, Ports: []int{8883}, Name: "OpenSSL", Version: "3.2.2"},
		{Path: "/usr/lib64/libssl.so.3.4", Programs: []string{"older-daemon"}}}
	r.Notes, r.Problems = []string{"A note."}, []string{"A problem."}
	return r
}

// windowsMachine has the sections only Windows has.
func windowsMachine() *hostreport.Report {
	entry := func(name, side, status string, primitives ...string) windowsreport.SChannelEntry {
		return windowsreport.SChannelEntry{Name: name, Side: side, Status: status, Setting: "Windows default (build 26100)", Primitives: primitives}
	}
	named := entry("secp256r1 (P-256)", "", windowsreport.StatusEnabled, "P-256")
	named.WindowsName = "NistP256"
	key := rsaKey(2048)
	aes, aesPrimitives := diskreport.CipherName("aes-xts-plain64", 256)
	off := func(e windowsreport.SChannelEntry) windowsreport.SChannelEntry { // by the registry
		e.Status, e.Setting = windowsreport.StatusDisabled, `Enabled=0 in SCHANNEL\`+e.Name
		return e
	}
	return &hostreport.Report{Mode: "host", ScanStarted: scanned, PackageManager: "Windows installed programs", FIPSMode: scalar.Unknown,
		Machine: hostreport.Machine{HostName: "windows.example", OS: "windows", OSName: "Windows Server 2025", Architecture: "amd64", Addresses: []string{"192.0.2.20"}},
		Running: &hostreport.RunningPrograms{},
		SChannel: &windowsreport.SChannel{WindowsBuild: 26100, DLL: `C:\Windows\System32\schannel.dll`,
			Protocols: []windowsreport.SChannelEntry{entry("SSL 2.0", "server", windowsreport.StatusNotSupported, "SSL-2.0"), entry("SSL 2.0", "client", windowsreport.StatusNotSupported, "SSL-2.0"), entry("TLS 1.0", "server", windowsreport.StatusOnRequest, "TLS-1.0"), entry("TLS 1.0", "client", windowsreport.StatusDisabled, "TLS-1.0"),
				off(entry("TLS 1.1", "server", "", "TLS-1.1")), entry("TLS 1.1", "client", windowsreport.StatusEnabled, "TLS-1.1"), entry("TLS 1.2", "server", windowsreport.StatusEnabled, "TLS-1.2"), entry("TLS 1.2", "client", windowsreport.StatusEnabled, "TLS-1.2"), entry("TLS 1.3", "server", windowsreport.StatusEnabled, "TLS-1.3"), entry("TLS 1.3", "client", windowsreport.StatusEnabled, "TLS-1.3")},
			CipherSuites:     []windowsreport.SChannelEntry{entry("TLS_AES_256_GCM_SHA384", "", windowsreport.StatusEnabled, "AES-256", "GCM"), entry("TLS_RSA_WITH_NULL_SHA256", "", windowsreport.StatusDisabled, "RSA-key-transport", "NULL-cipher"), off(entry("TLS_RSA_WITH_RC4_128_SHA", "", "", "RSA-key-transport", "RC4"))},
			CipherSuitesFrom: "group policy", Groups: []windowsreport.SChannelEntry{entry("X25519MLKEM768", "", windowsreport.StatusEnabled, "X25519", "ML-KEM-768"), named}, GroupsFrom: "Windows default",
			SignatureSchemes: []windowsreport.SChannelEntry{entry("rsa_pss_rsae_sha256", "", windowsreport.StatusEnabled, "RSA", "PSS", "SHA-256")}, SignatureSchemesFrom: "Windows default",
			KeySizes:      []windowsreport.SChannelKeySize{{Name: "Diffie-Hellman, as a client", Bits: 1024, Setting: "Windows default (build 26100)", Primitives: []string{"FFDH-1024"}}, {Name: "RSA key exchange, as a client", Bits: 1024, Setting: "Windows default (build 26100)"}},
			OtherSettings: []string{"EventLogging = 1"}, RegistryKeys: []string{"SCHANNEL"}},
		WindowsCrypto: &windowsreport.Crypto{SystemFiles: []windowsreport.File{{Name: "bcryptprimitives.dll", Path: `C:\Windows\System32\bcryptprimitives.dll`, Version: "10.0.26100.1", Description: "Primitives", Role: "CNG"}},
			CNGAlgorithms: []windowsreport.CNGAlgorithm{{Name: "ML-KEM", Kind: "key encapsulation"}, {Name: "RSA", Kind: "encryption"}}},
		Kerberos: []kerberosreport.Setting{
			{Name: kerberosreport.Permitted, File: "/usr/local/etc/krb5.conf", Types: []settingreport.Algorithm{{Name: "aes256-cts-hmac-sha384-192", Primitives: []string{"AES-256", "HMAC-SHA-384"}}, {Name: "arcfour-hmac", Primitives: []string{"RC4", "HMAC-MD5"}}}},
			{Name: kerberosreport.Keys, File: "/etc/krb5kdc/kdc.conf", Realm: "EXAMPLE.COM", Server: true, Types: []settingreport.Algorithm{{Name: "aes256-cts-hmac-sha384-192", Primitives: []string{"AES-256", "HMAC-SHA-384"}}}},
			{Name: kerberosreport.Permitted, File: "/etc/krb5kdc/kdc.conf", Server: true, Container: "Docker container kdc", Types: []settingreport.Algorithm{{Name: "aes128-cts-hmac-sha1-96", Primitives: []string{"AES-128", "HMAC-SHA-1"}}}}},
		WinHTTP: []windowsreport.WinHTTPSetting{{Programs: "64-bit", Protocols: []string{"TLS 1.2", "TLS 1.3"}, AllowsTLS13: true}, {Programs: "32-bit", Protocols: []string{"TLS 1.0"}}},
		DiskEncryption: &diskreport.Encryption{DisksNotReadable: 1, Volumes: []diskreport.Volume{{Device: "C:", Format: "BitLocker", Unprotected: true, Cipher: "XTS-AES 128", KeyBits: 256, Algorithm: aes, Primitives: aesPrimitives,
			Unlock: []diskreport.UnlockMethod{{Type: "clear key", PublicKey: scalar.No}}}}},
		TPM:        &diskreport.TPM{Version: "1.2", Note: "too old for Secure Boot measurements"},
		RefusedCAs: []trustreport.RefusedCAs{},
		StoreCertificates: []certreport.CertificateFile{
			{Store: `LocalMachine\CA`, FriendlyName: "Issuing", Owner: "machine", Subject: "CN=Store Issuing", Issuer: "CN=Store Root", NotBefore: before, NotAfter: after, CA: true, SHA256Fingerprint: "c5", PublicKey: &key, SignatureAlgorithm: "SHA256-RSA"},
			{Store: `LocalMachine\TrustedPeople`, Owner: "machine", Subject: "CN=Peer", Issuer: "CN=Peer", NotBefore: before, NotAfter: after, SelfSigned: true, SHA256Fingerprint: "c6", PublicKey: &key, SignatureAlgorithm: "SHA1-RSA", PrivateKey: "in the store"}},
		StoreCertificatesLeftOut: []certreport.StoreLeftOut{{Reason: "Windows' own", Certificates: 12}, {Reason: "expired", Certificates: 1}},
		Packages:                 []softwarereport.Package{{Manager: "windows", Name: "Sample Crypto Tool", Version: "1.0", Publisher: "Example Ltd"}},
		SecureBoot:               &signingreport.SecureBoot{State: "off"},
	}
}

func TestFullReports(t *testing.T) {
	for name, report := range map[string]*hostreport.Report{"linux": linuxMachine(), "windows": windowsMachine()} {
		// A scan works out the readiness answers; reading a saved report only
		// does it from the facts saved with them, which these do not have.
		report.PQReadiness = readiness.Assess(list.All(), report)
		pol := policy.Default(list.All())
		judge.Host(list.All(), pol, report)
		var text bytes.Buffer
		if err := output.WriteHostText(list.All(), &text, report); err != nil {
			t.Fatal(err)
		}
		compareWithCopy(t, name+".txt", text.String())
		compareWithCopy(t, name+".cbom.json", indented(t, cbom.BuildHost(list.All(), report)))
		compareWithCopy(t, name+".verdicts.json", indented(t, report.Verdicts))
	}
}

// TestFullResults does the same for what "clavesight report --full" writes
// about the scans in the newest release's results file: a real SSH server, web
// server, client and machine (internal/data/results/testdata).
func TestFullResults(t *testing.T) {
	const file = "v0.7.1.jsonl"
	records, _, err := results.Read(filepath.Join("..", "..", "internal", "data", "results", "testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	servers, clients, hosts, failed := results.Latest(records)
	pol := policy.Default(list.All())
	judgeRecords(servers, clients, hosts, pol)
	var text bytes.Buffer
	if err := writeFromResults(&text, servers, clients, hosts, failed, file, true, formatText, false, pol); err != nil {
		t.Fatal(err)
	}
	compareWithCopy(t, "results.txt", text.String())
}

// made is the line that says when "clavesight report" wrote the overview.
var made = regexp.MustCompile(`(?m)^(Made: +).*$`)

// policyVersion is the date in the built-in policy's name, which changes
// with every change to the policy, whatever it does to these reports.
var policyVersion = regexp.MustCompile(`policy, version \d{4}-\d\d-\d\d`)

// serialNumber is the CBOM's own number, which is different every time.
var serialNumber = regexp.MustCompile(`urn:uuid:[0-9a-f-]+`)

// indented is value as JSON with a line for each field, so that a
// difference is easy to find.
func indented(t *testing.T, value any) string {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return serialNumber.ReplaceAllString(string(data), "urn:uuid:(different every time)") + "\n"
}

// compareWithCopy compares got with the copy kept in testdata/reports, and
// shows the first line that differs. With -update it writes the copy instead.
func compareWithCopy(t *testing.T, name, got string) {
	t.Helper()
	got = policyVersion.ReplaceAllString(got, "policy, version (date)")
	got = made.ReplaceAllString(got, "${1}(now)")
	path := filepath.Join("testdata", "reports", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Git may have given the copy Windows line ends.
	want := strings.ReplaceAll(string(data), "\r\n", "\n")
	if got == want {
		return
	}
	gotLines, wantLines := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i := range max(len(gotLines), len(wantLines)) {
		g, w := "(the end)", "(the end)"
		if i < len(gotLines) {
			g = gotLines[i]
		}
		if i < len(wantLines) {
			w = wantLines[i]
		}
		if g != w {
			t.Errorf("%s, line %d:\n got  %s\n want %s\nIf this is meant, run with -update and read the changes.", path, i+1, g, w)
			return
		}
	}
}
