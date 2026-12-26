package main

// The SSH and Java sections of made-up machines, under each built-in policy,
// compared with stored copies as in fullreport_test.go (which says how to write
// them again). Between them they hold what is seldom on one machine: settings
// that could not be read, keys and authorities that could not be described, and
// a Java in each state its answer can have.

import (
	"fmt"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
)

// sshNames are algorithms by their SSH names, with their primitives.
func sshNames(primitives func(string) []string, names ...string) []settingreport.Algorithm {
	list := []settingreport.Algorithm{}
	for _, name := range names {
		list = append(list, settingreport.Algorithm{Name: name, Primitives: primitives(name)})
	}
	return list
}

// sshMachine has two servers and three clients whose settings were read.
func sshMachine() *hostreport.Report {
	r := emptyHost()
	rsa := settingreport.Algorithm{Name: "ssh-rsa", Primitives: sshreport.HostKeyAlgorithmPrimitives("ssh-rsa")}
	ecdsa := settingreport.Algorithm{Name: "ecdsa-sha2-nistp256", Primitives: sshreport.HostKeyAlgorithmPrimitives("ecdsa-sha2-nistp256")}
	ed25519 := settingreport.Algorithm{Name: "ssh-ed25519", Primitives: sshreport.HostKeyAlgorithmPrimitives("ssh-ed25519")}
	r.SSHServers = []opensshreport.Server{
		{Software: "OpenSSH", Path: "/etc/ssh/sshd_config", Files: []string{"/etc/ssh/sshd_config"}, Program: "/usr/sbin/sshd", Starts: opensshreport.StartsYes,
			KexSetting: "curve25519-sha256", KexSetIn: "/etc/ssh/sshd_config", KeyExchange: sshNames(sshreport.KeyExchangePrimitives, "curve25519-sha256"),
			CiphersSetting: "aes128-cbc", CiphersSetIn: "/etc/ssh/sshd_config", Ciphers: sshNames(sshreport.CipherPrimitives, "aes128-cbc"),
			MACsSetting: "-hmac-sha1", MACsSetIn: "/etc/ssh/sshd_config",
			HostKeysUnreadable: "/etc/ssh/keys.conf",
			// The Ed25519 keys and authorities below are then refused.
			SignatureSettings: []opensshreport.SignatureSetting{
				{Name: "PubkeyAcceptedAlgorithms", Setting: "rsa-sha2-512", SetIn: "/etc/ssh/sshd_config", Algorithms: sshNames(sshreport.HostKeyAlgorithmPrimitives, "rsa-sha2-512")},
				{Name: "CASignatureAlgorithms", Setting: "-*ed25519*", SetIn: "/etc/ssh/sshd_config"},
				{Name: "HostbasedAuthentication", Setting: "yes", SetIn: "/etc/ssh/sshd_config"},
				{Name: "HostbasedAcceptedAlgorithms", Setting: "ssh-ed25519", SetIn: "/etc/ssh/sshd_config", Algorithms: sshNames(sshreport.HostKeyAlgorithmPrimitives, "ssh-ed25519")},
				{Name: "RequiredRSASize", Setting: "2048", SetIn: "/etc/ssh/sshd_config"}},
			HostKeys: []opensshreport.HostKey{
				{Path: "/etc/ssh/rsa", Type: "ssh-rsa", Kind: "RSA", Bits: 1024, SHA256Fingerprint: "SHA256:one", Algorithm: rsa},
				{Path: "/etc/ssh/ecdsa", Type: "ecdsa-sha2-nistp256", Kind: "ECDSA", Bits: 256, Curve: "P-256", SHA256Fingerprint: "SHA256:two", Algorithm: ecdsa, NotOffered: true},
				{Path: "/etc/ssh/lost", Note: "no public key beside it"}},
			HostCertificates: []opensshreport.HostCertificate{
				{Path: "/etc/ssh/lost-cert.pub", Note: "not found"},
				{Path: "/etc/ssh/ecdsa-cert.pub", KeyKind: "ECDSA", Bits: 256, Curve: "P-256", Key: ecdsa, KeyID: "web", ValidAfter: "2020-01-02", ValidBefore: "2021-01-02", Expired: true,
					Authority: ed25519, AuthorityKind: "Ed25519", AuthoritySHA256: "SHA256:ca"}},
			UserCAKeys: []opensshreport.AuthorityKey{{File: "/etc/ssh/lost-ca.pub", Note: "not found"},
				{File: "/etc/ssh/ca.pub", Type: "ssh-ed25519", Kind: "Ed25519", SHA256Fingerprint: "SHA256:users", Comment: "user CA", Algorithm: ed25519}},
			AuthorizedKeys: &opensshreport.AuthorizedKeys{Files: ".ssh/authorized_keys", Command: "/usr/bin/keys", Keys: 4, Users: 2, NotRead: 1,
				Kinds: []opensshreport.AuthorizedKeyKind{{Key: "RSA 1024 bits", Algorithm: "RSA", Bits: 1024, Count: 2}, {Key: "Ed25519", Algorithm: "Ed25519", Count: 1}},
				UserKeys: []opensshreport.UserKey{{User: "ann", File: "/home/ann/.ssh/authorized_keys", Lines: []int{1, 4}, Key: "RSA 1024 bits", Algorithm: "RSA", Bits: 1024},
					{User: "bob", File: "/home/bob/.ssh/authorized_keys", Lines: []int{2}, Key: "Ed25519", Algorithm: "Ed25519"}},
				Authorities: []opensshreport.AuthorizedAuthority{{User: "bob", File: "/home/bob/.ssh/authorized_keys", Line: 3, Key: "Ed25519", Algorithm: "Ed25519"}}}},
		{Path: "/usr/local/etc/ssh/sshd_config", Files: []string{"/usr/local/etc/ssh/sshd_config"}, Program: "/usr/local/sbin/sshd", Version: "10.6", Starts: opensshreport.StartsNo,
			SignatureSettings:     []opensshreport.SignatureSetting{{Name: "PubkeyAcceptedAlgorithms", ForSome: true}},
			AuthenticationMethods: "password", AuthenticationMethodsSetIn: "/usr/local/etc/ssh/sshd_config",
			PubkeyAuthentication: "no", PubkeyAuthenticationSetIn: "/usr/local/etc/ssh/sshd_config",
			// Nobody can log in with a key, so the one there is not accepted.
			AuthorizedKeys: &opensshreport.AuthorizedKeys{Files: ".ssh/authorized_keys", Users: 1, Keys: 1,
				Kinds:    []opensshreport.AuthorizedKeyKind{{Key: "Ed25519", Algorithm: "Ed25519", Count: 1}},
				UserKeys: []opensshreport.UserKey{{User: "eve", File: "/home/eve/.ssh/authorized_keys", Lines: []int{1}, Key: "Ed25519", Algorithm: "Ed25519"}}}}}
	r.SSHClients = []opensshreport.Client{
		{Software: "OpenSSH", Path: "/etc/ssh/ssh_config", Files: []string{"/etc/ssh/ssh_config"}, Program: "/usr/bin/ssh", Version: "10.0",
			CiphersSetting: "aes256-ctr", CiphersSetIn: "/etc/ssh/ssh_config", Ciphers: sshNames(sshreport.CipherPrimitives, "aes256-ctr"),
			MACsSetting: "hmac-sha2-256", MACsSetIn: "/etc/ssh/ssh_config", MACs: sshNames(sshreport.MACPrimitives, "hmac-sha2-256"),
			// The crypto policy's names are shown as written, and not listed.
			SignatureSettings: []opensshreport.SignatureSetting{
				{Name: "HostKeyAlgorithms", Setting: "+ssh-rsa", SetIn: "/etc/ssh/ssh_config", ForSome: true, Algorithms: sshNames(sshreport.HostKeyAlgorithmPrimitives, "ssh-rsa")},
				{Name: "CASignatureAlgorithms", Setting: "rsa-sha2-256", SetIn: "/etc/crypto-policies/back-ends/openssh.config", Algorithms: sshNames(sshreport.HostKeyAlgorithmPrimitives, "rsa-sha2-256")}},
			HostAuthorities: []opensshreport.AuthorityKey{{File: "/etc/ssh/ssh_known_hosts", Hosts: "*.example.com", Type: "ssh-ed25519", Kind: "Ed25519", SHA256Fingerprint: "SHA256:hosts", Algorithm: ed25519},
				{File: "/etc/ssh/ssh_known_hosts2", Note: "damaged"}},
			Overrides: []opensshreport.ClientOverride{
				{File: "/etc/ssh/ssh_config", Condition: "Host old", Value: "-mlkem*,sntrup*"},
				{File: "/etc/ssh/ssh_config", Condition: "Host older", Value: "-mlkem768x25519-sha256"},
				{File: "/etc/ssh/ssh_config", Condition: "Host new", Value: "mlkem*"}}},
		{Path: "/opt/ssh/ssh_config", Program: "/opt/ssh/ssh", Version: "10.6",
			SignatureSettings: []opensshreport.SignatureSetting{{Name: "PubkeyAcceptedAlgorithms", Setting: "ssh-ed25519", SetIn: "/opt/ssh/ssh_config", Algorithms: sshNames(sshreport.HostKeyAlgorithmPrimitives, "ssh-ed25519")}},
			KexSetting:        "curve25519-sha256", KexSetIn: "/opt/ssh/ssh_config", KeyExchange: sshNames(sshreport.KeyExchangePrimitives, "curve25519-sha256")},
		{Path: "/opt/unknown/ssh_config", Program: "/opt/unknown/ssh",
			Overrides: []opensshreport.ClientOverride{{File: "/opt/unknown/ssh_config", Condition: "Host old", Value: "+curve25519-sha256"}}}}
	return r
}

// closedSSHMachine is a machine whose SSH settings could not be read.
func closedSSHMachine() *hostreport.Report {
	r := emptyHost()
	r.SSHServers = []opensshreport.Server{{Path: "/etc/ssh/sshd_config", Starts: opensshreport.StartsYes, Program: "/usr/sbin/sshd", Version: "10.2", Unreadable: "/etc/ssh/sshd_config", HostKeysUnreadable: "/etc/ssh/sshd_config",
		HostKeyAlgorithmsSetting: "ssh-ed25519", HostKeyAlgorithmsSetIn: "/etc/ssh/sshd_config.d/1.conf", HostKeyAlgorithms: sshNames(sshreport.HostKeyAlgorithmPrimitives, "ssh-ed25519")}}
	r.SSHClients = []opensshreport.Client{{Path: "/etc/ssh/ssh_config", Program: "/usr/bin/ssh", Version: "10.2", Unreadable: "/etc/ssh/ssh_config"}}
	return r
}

// containerSSHMachine has OpenSSH in two images that share it and are set up
// differently, in one that nothing explains, and in a container that was changed.
func containerSSHMachine() *hostreport.Report {
	r := emptyHost()
	const base, top, other = "/var/lib/docker/overlay2/base/diff", "/var/lib/docker/overlay2/top/diff", "/var/lib/docker/overlay2/other/diff"
	const policyFile = "/etc/crypto-policies/back-ends/opensshserver.config"
	classical := opensshreport.ContainerSetting{Layers: []string{base}, KexSetting: "curve25519-sha256", KexSetIn: policyFile,
		CiphersSetting: "aes256-gcm@openssh.com,aes128-cbc", CiphersSetIn: policyFile, MACsSetting: "hmac-sha2-256-etm@openssh.com,hmac-sha1", MACsSetIn: policyFile}
	hybrid := opensshreport.ContainerSetting{Layers: []string{base, top}, KexSetting: "mlkem768x25519-sha256,curve25519-sha256", KexSetIn: policyFile}
	r.ContainerSSH = []opensshreport.InContainers{
		{Path: base + "/usr/sbin/sshd", Server: true, Version: "9.9", Settings: []opensshreport.ContainerSetting{classical, hybrid}},
		{Path: base + "/usr/bin/ssh", Version: "9.9", Settings: []opensshreport.ContainerSetting{{Layers: []string{base}}, {Layers: []string{base, top}}}},
		{Path: other + "/usr/sbin/sshd", Server: true, Version: "9.9", Settings: []opensshreport.ContainerSetting{{Layers: []string{other}, NotRead: "it is in a container's own files"}}},
		{Path: "/usr/sbin/sshd", Server: true, Version: "9.9", Container: "Docker container web", Settings: []opensshreport.ContainerSetting{{Layers: []string{}, KexSetting: "curve25519-sha256", KexSetIn: policyFile}}}}
	r.ReadinessFacts = &hostreport.ReadinessFacts{Files: []hostreport.FileUse{}, Images: []hostreport.ContainerImage{
		{Name: "Docker image base:1", Layers: classical.Layers}, {Name: "Docker image top:1", Layers: hybrid.Layers}}}
	r.ContainerFolders = []hostreport.ContainerFolder{{Folder: base, Is: "a layer of Docker images base:1, top:1"}, {Folder: other, Is: "Docker container box"}}
	return r
}

// javaMachine has a Java in each state, and programs that run on them.
func javaMachine() *hostreport.Report {
	r := emptyHost()
	refused := []string{"SSLv3", "TLSv1", "TLSv1.1", "RC4", "DES", "MD5withRSA", "DH keySize < 1024", "EC keySize < 224", "3DES_EDE_CBC", "anon", "NULL", "ECDH", "TLS_RSA_*"}
	files := []string{"/opt/java.security"}
	packaged := &softwarereport.Package{Manager: "rpm", Name: "java-21-openjdk", Version: "1:21.0.13", PURL: "pkg:rpm/almalinux/java-21-openjdk@21.0.13"}
	r.Java = []javareport.Installation{
		{Path: "/opt/jdk17", Version: "17.0.12", ImageType: "JDK", FoundBy: "disk search", NotFromPackage: true, HybridGroupInFiles: scalar.No, HybridGroupByDefault: scalar.No, TLSDisabledAlgorithms: refused, CertPathDisabledAlgorithms: refused, SettingsFiles: files},
		{Path: "/opt/jre8", Version: "1.8.0_202", ImageType: "JRE", FoundBy: "disk search", HybridGroupInFiles: scalar.No, HybridGroupByDefault: scalar.No, SettingsFiles: files},
		{Path: "/opt/unknown", FoundBy: "disk search"},
		{Path: "/opt/jlinked", Version: "17.0.12", FoundBy: "disk search"},
		{Path: "/opt/jdk17-new", Version: "17.0.22", ImageType: "JDK", Vendor: "Oracle Corporation", FoundBy: "disk search", HybridGroupInFiles: scalar.Yes, TLSDisabledAlgorithms: refused, CertPathDisabledAlgorithms: refused, SettingsFiles: files},
		{Path: "/opt/jdk27", Version: "27.0.1", ImageType: "JDK", Vendor: "Oracle Corporation", FoundBy: "JAVA_HOME", HybridGroupInFiles: scalar.Yes, HybridGroupByDefault: scalar.Yes, TLSDisabledAlgorithms: refused, CertPathDisabledAlgorithms: refused, SettingsFiles: files,
			TrustStore: "/opt/jdk27/lib/security/cacerts", Providers: []string{"SUN", "SunJSSE"}},
		{Path: "/opt/jdk28-off", Version: "28", ImageType: "JDK", FoundBy: "disk search", HybridGroupInFiles: scalar.Yes, HybridGroupByDefault: scalar.Yes, TLSDisabledAlgorithms: append([]string{"X25519MLKEM768"}, refused...), CertPathDisabledAlgorithms: refused, SettingsFiles: files},
		{Path: "/usr/lib/jvm/java-21", Version: "21.0.13", ImageType: "JDK", Vendor: "Red Hat, Inc.", FoundBy: "Java folder", Package: packaged, HybridGroupInFiles: scalar.No, HybridGroupByDefault: scalar.No, TLSDisabledAlgorithms: refused, CertPathDisabledAlgorithms: refused,
			FollowsCryptoPolicy: scalar.Yes, CryptoPolicyHow: "an include line", SettingsFiles: []string{"/etc/java/java.security"}, Providers: []string{"SUN"}, ProvidersNote: "in FIPS mode",
			Running: []javareport.Run{{Program: "shop", SecurityFile: "/opt/shop.security", SecurityStatus: javareport.SecurityNotRead}}},
		{Path: "/opt/jdk27-newer", Version: "27.0.2", ImageType: "JDK", FoundBy: "disk search", HybridGroupInFiles: scalar.Yes, HybridGroupByDefault: scalar.Yes, TLSDisabledAlgorithms: refused, CertPathDisabledAlgorithms: refused, SettingsFiles: files, FollowsCryptoPolicy: scalar.No}}
	r.JavaLibraries = []javareport.Library{
		{Name: "Bouncy Castle", Artifact: "org.bouncycastle:bcprov-jdk18on", Version: "1.87", Group: "org.bouncycastle", MavenArtifact: "bcprov-jdk18on", PURL: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.87", Archive: "/opt/shop.war", Inside: "WEB-INF/lib/bcprov.jar", IdentifiedBy: "pom.properties", FoundInFile: []string{catalogue.MLKEM}, Package: packaged},
		{Name: "Bouncy Castle", Artifact: "bctls", Version: "1.87", Archive: "/opt/first.jar", IdentifiedBy: "manifest", FoundInFile: []string{catalogue.ArchiveTLS, catalogue.HybridGroup, catalogue.ArchiveHybridFirst}},
		{Name: "Bouncy Castle", Artifact: "bctls", Version: "1.85", Archive: "/opt/later.jar", IdentifiedBy: "manifest", FoundInFile: []string{catalogue.ArchiveTLS, catalogue.HybridGroup}},
		{Name: "Bouncy Castle", Artifact: "bctls", Version: "1.70", Archive: "/opt/without.jar", IdentifiedBy: "manifest", FoundInFile: []string{catalogue.ArchiveTLS}},
		{Name: "Bouncy Castle", Artifact: "bctls-fips", Version: "2.1.25", Archive: "/opt/fips.jar", IdentifiedBy: "manifest", FoundInFile: []string{catalogue.ArchiveTLS, catalogue.HybridGroup}},
		{Name: "Bouncy Castle", Archive: "/opt/packed.jar", IdentifiedBy: "class files (shaded)", FoundInFile: []string{}},
		{Name: "Tink", Archive: "/opt/packed.jar", IdentifiedBy: "class files (shaded)", FoundInFile: []string{}},
		{Name: "Tink", Artifact: "tink", Version: "1.15", Archive: "/opt/tink.jar", IdentifiedBy: "file name", FoundInFile: []string{}}}
	r.Running = &hostreport.RunningPrograms{JavaPrograms: []javareport.Program{
		{Name: "shop", NameFrom: "jar manifest", Path: "/opt/shop.war", Installation: "/usr/lib/jvm/java-21", Ports: []int{8080, 8443}, Processes: 1},
		{Name: "Apache Kafka", NameFrom: "known server", Installation: "/opt/jdk27", Processes: 2},
		{Name: "tool", NameFrom: "jar file name", Path: "/opt/tool.jar", Processes: 1},
		{Name: "com.example.Main", NameFrom: "main class", Installation: "/opt/jdk28-off", Processes: 1}}}
	return r
}

func TestFullSSHAndJava(t *testing.T) {
	for name, machine := range map[string]func() *hostreport.Report{"ssh": sshMachine, "ssh-closed": closedSSHMachine, "ssh-containers": containerSSHMachine, "java": javaMachine} {
		for _, use := range []string{policy.Standard, policy.Strict} {
			compareUnderPolicy(t, fmt.Sprintf("%s-%s.txt", name, use), machine(), use)
		}
	}
}
