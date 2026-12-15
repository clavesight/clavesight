package cbom

// This file builds a CBOM from a host report ("clavesight host -format cbom"): a
// scan of the machine clavesight ran on.
//
//   - The CBOM's subject (metadata.component) is the machine, as a
//     component of type "operating-system", with its name, operating
//     system and version. FIPS mode, the crypto policy's name and
//     openssl.cnf facts are its properties.
//   - Each cryptographic library found is a component of type "library",
//     with its version, its package identifier (purl) if it came from a
//     package, and its primitives. bom-ref "library:<path>@<version>",
//     so the same library at the same version on two machines is one
//     component in an environment CBOM.
//   - Other cryptography packages are "library" components too, with
//     bom-ref "package:<purl>".
//   - Each Go program is a component of type "application",
//     bom-ref "go:<path>@<Go version>", and each library inside a Java
//     archive one of type "library", bom-ref "jar:<archive>!<inside>@<version>",
//     with a Maven purl when known. What the disk search covered is a
//     property of the host.
//   - Each Java installation is a component of type "framework", bom-ref
//     "java:<path>@<version>", with its settings, security providers and
//     the result of each check as properties.
//   - On Windows: SChannel's settings become protocol components, one
//     per TLS version it allows ("protocol:schannel:TLS 1.3"), with the
//     usable cipher suites and the same algorithm components; Windows'
//     cryptography files are "library" components (CNG's algorithm list
//     is a property of bcryptprimitives.dll), and installed programs
//     with their own cryptography are "application" components, bom-ref
//     "package:windows:<name>@<version>" (they have no purl). FIPS mode
//     is a host property, as on Linux.
//   - Red Hat's crypto policy becomes protocol components, one per TLS
//     version it allows ("protocol:crypto-policy:TLS 1.3") and one for the
//     SSH server, pointing at the same algorithm components a network scan
//     uses ("algorithm:x25519"), so what a machine allows and what a
//     server offers can be compared in an environment CBOM.
//   - Each OpenSSH server (sshd_config) is a protocol component too,
//     "protocol:sshd:<path>", pointing at the key exchanges and host key
//     algorithms its own file allows and at its host keys (as algorithm
//     components named "RSA 3072", "Ed25519"...).

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/certinfo"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// BuildHost makes a CycloneDX CBOM from one host report.
func BuildHost(report *hostreport.Report) *BOM {
	b := newBuilder(report.ScanStarted, hostComponent(report))
	for _, library := range report.Libraries {
		b.add(libraryComponent(library))
	}
	for _, j := range report.Java {
		b.add(javaComponent(j))
	}
	for _, g := range report.GoPrograms {
		b.add(goComponent(g))
	}
	for _, d := range report.DotNetPrograms {
		b.add(dotNetComponent(d))
	}
	for _, l := range report.JavaLibraries {
		b.add(javaLibraryComponent(l))
	}
	for _, p := range report.Packages {
		b.add(packageComponent(p))
	}
	if report.CryptoPolicy != nil {
		b.addCryptoPolicy(report.CryptoPolicy)
	}
	b.addSSHServers(report.SSHServers, report.Verdicts)
	b.addSSHClients(report.SSHClients)
	if report.WindowsCrypto != nil {
		for _, f := range report.WindowsCrypto.SystemFiles {
			b.add(windowsFileComponent(f, report.WindowsCrypto))
		}
	}
	if report.SChannel != nil {
		b.addSChannel(report.SChannel)
	}
	if report.DiskEncryption != nil {
		b.addDiskEncryption(report.DiskEncryption)
	}
	if report.VPN != nil {
		b.addVPN(report.VPN)
	}
	b.addProvides(report)
	b.addTrustStores(report)
	b.addMachineCertificates(report.Certificates)
	b.addCertificateFiles(report.CertificateFiles)
	b.addCertificateFiles(report.StoreCertificates)
	b.addKeyFiles(report.KeyFiles)
	b.addSigningKeys(report.SigningKeys)
	b.addSecureBoot(report.SecureBoot)
	b.addKernelKeys(report.KernelKeys)
	b.addNotes(report.Notes, report.Problems)
	return b.bom
}

// hostComponent describes the scanned machine.
func hostComponent(report *hostreport.Report) *Component {
	m := report.Machine
	properties := []Property{
		{"clavesight:role", "host"},
		{"clavesight:os", m.OS},
		{"clavesight:architecture", m.Architecture},
		{"clavesight:administrator", m.Administrator},
		{"clavesight:fips-mode", report.FIPSMode},
	}
	if m.OSID != "" {
		properties = append(properties, Property{"clavesight:os-id", m.OSID})
	}
	if m.MachineID != "" {
		properties = append(properties, Property{"clavesight:machine-id", m.MachineID + " (from " + m.MachineIDSource + ")"})
	}
	for _, address := range m.Addresses {
		properties = append(properties, Property{"clavesight:ip-address", address})
	}
	if report.PackageManager != "" {
		properties = append(properties, Property{"clavesight:package-manager", report.PackageManager})
	}
	if report.CryptoPolicy != nil {
		properties = append(properties, Property{"clavesight:crypto-policy", report.CryptoPolicy.Name})
	}
	if report.TPM != nil {
		properties = append(properties, Property{"clavesight:tpm", report.TPM.String()})
	}
	if d := report.DotNet; d != nil {
		for _, s := range d.Settings {
			properties = append(properties, Property{"clavesight:dotnet-framework", fmt.Sprintf(
				"%s, %s programs: SystemDefaultTlsVersions %q, SchUseStrongCrypto %q (empty = not set)",
				s.Runtime, s.Programs, s.SystemDefaultTLSVersions, s.SchUseStrongCrypto)})
		}
	}
	for _, server := range report.SSHServers {
		text := server.Path + ": KexAlgorithms " + server.KexSetting
		switch {
		case server.Unreadable != "":
			text = server.Path + ": not known, could not read " + server.Unreadable
		case server.KexSetting == "":
			text += "not set (sshd's default)"
		default:
			text += " (set in " + server.KexSetIn + ")"
		}
		if server.Version != "" {
			text += "; OpenSSH " + server.Version
		}
		if server.HostKeyAlgorithmsSetting != "" {
			text += "; HostKeyAlgorithms " + server.HostKeyAlgorithmsSetting + " (set in " + server.HostKeyAlgorithmsSetIn + ")"
		}
		if server.CiphersSetting != "" {
			text += "; Ciphers " + server.CiphersSetting + " (set in " + server.CiphersSetIn + ")"
		}
		if server.MACsSetting != "" {
			text += "; MACs " + server.MACsSetting + " (set in " + server.MACsSetIn + ")"
		}
		properties = append(properties, Property{"clavesight:ssh-server-config", text})
	}
	for _, client := range report.SSHClients {
		text := client.Path + ": KexAlgorithms " + client.KexSetting
		switch {
		case client.Unreadable != "":
			text = client.Path + ": not known, could not read " + client.Unreadable
		case client.KexSetting == "":
			text += "not set (ssh's default)"
		default:
			text += " (set in " + client.KexSetIn + ")"
		}
		if client.Version != "" {
			text += "; OpenSSH " + client.Version
		}
		if client.CiphersSetting != "" {
			text += "; Ciphers " + client.CiphersSetting + " (set in " + client.CiphersSetIn + ")"
		}
		if client.MACsSetting != "" {
			text += "; MACs " + client.MACsSetting + " (set in " + client.MACsSetIn + ")"
		}
		if len(client.Overrides) > 0 {
			text += "; " + strconv.Itoa(len(client.Overrides)) + " settings for some hosts"
		}
		properties = append(properties, Property{"clavesight:ssh-client-config", text})
	}
	if d := report.DiskSearch; d != nil {
		properties = append(properties, Property{"clavesight:disk-search", fmt.Sprintf(
			"searched %s; %d folders, %d files in %.1f seconds; %d folders and %d archives not readable",
			strings.Join(d.Started, ", "), d.Folders, d.Files, d.Seconds, d.FoldersNotRead, d.ArchivesNotRead)})
	}
	for _, config := range report.OpenSSLConfigs {
		text := config.Path + ": providers " + orNoneText(strings.Join(config.Providers, ", "))
		if len(config.AutomaticProviders) > 0 {
			text += "; loaded automatically in FIPS mode: " + strings.Join(config.AutomaticProviders, ", ")
		}
		if config.UsesCryptoPolicy {
			text += "; uses the crypto policy"
		}
		if len(config.Settings) > 0 {
			text += "; own settings: " + strings.Join(config.Settings, "; ")
		}
		properties = append(properties, Property{"clavesight:openssl-config", text})
	}
	return &Component{
		Type:        "operating-system",
		BOMRef:      "host",
		Name:        m.HostName,
		Version:     m.OSVersion,
		Description: m.OSName,
		Properties:  properties,
	}
}

// addTrustStores describes the trust stores on the host component (one
// clavesight:trust-store property each, and the refused CAs), and adds a
// certificate component for every trusted root. All of them, not only the
// weak ones: an inventory must answer questions such as "which machines
// still trust this CA?" when a CA is distrusted. In an environment CBOM
// each root is one component, shared by every host that trusts it, so the
// long lists cost little there.
//
// The certificate component holds only facts about the certificate, so
// the environment CBOM can share it between hosts and with the servers
// whose chains lead to it. A root with something more to say on this
// machine (added locally, from Group Policy, trusted only for some uses,
// not a CA) also gets a clavesight:trusted-root property of the host,
// naming its store. A plain root from the operating system's list gets
// none: hundreds of identical lines would say nothing the host's
// dependencies do not, and the JSON report says which stores hold it.
func (b *builder) addTrustStores(report *hostreport.Report) {
	host := b.bom.Metadata.Component
	for _, store := range report.TrustStores {
		text := fmt.Sprintf("%s (%s): %d roots, %d added locally, %d expired and %d not self-signed left out",
			store.Path, store.Kind, len(store.Roots), store.AddedLocally, store.ExpiredLeftOut, store.NotSelfSignedLeftOut)
		if len(store.AlsoAt) > 0 {
			text += "; same list at " + strings.Join(store.AlsoAt, ", ")
		}
		if len(store.UsedBy) > 0 {
			text += "; default for " + strings.Join(store.UsedBy, ", ")
		}
		host.Properties = append(host.Properties, Property{"clavesight:trust-store", text})

		for _, root := range store.Roots {
			ref := b.addX509(rootCertificate(root))
			plain := root.Source == hostreport.SourceDistribution && len(root.TrustedFor) == 0 && len(root.Limits) == 0 && !root.NotACA
			if plain {
				continue
			}
			text := ref + " in " + store.Path
			switch root.Source {
			case hostreport.SourceAddedLocally:
				text += "; added locally from " + root.AddedFrom
			case hostreport.SourceGroupPolicy, hostreport.SourceActiveDirectory:
				text += "; from " + root.Source
			}
			if len(root.TrustedFor) > 0 {
				text += "; trusted for " + strings.Join(root.TrustedFor, ", ")
			}
			for _, limit := range root.Limits {
				text += "; " + limit
			}
			if root.NotACA {
				text += "; not a CA certificate, trusted only as itself"
			}
			host.Properties = append(host.Properties, Property{"clavesight:trusted-root", text})
		}
	}
	for _, refused := range report.RefusedCAs {
		host.Properties = append(host.Properties, Property{"clavesight:refused-cas",
			fmt.Sprintf("%s: %d", refused.Path, refused.Count)})
	}
}

// addMachineCertificates adds the machine's own certificates, each with the
// issuers above it that were found, as certificate components (the same
// kind a server's chain gives, so the environment CBOM shares a certificate
// between the machine that holds it and the server that sends it). A host
// property for each says where it is, where its private key is, which
// service uses it and whether that service was running.
func (b *builder) addMachineCertificates(certificates []hostreport.MachineCertificate) {
	host := b.bom.Metadata.Component
	for _, c := range certificates {
		issuer := ""
		if len(c.Chain) > 0 {
			issuer = c.Chain[0].SHA256Fingerprint
		}
		ref := b.addX509(x509Certificate{
			name:               certificateName(c.Subject, nil, c.SHA256Fingerprint),
			subject:            c.Subject,
			issuer:             c.Issuer,
			notBefore:          c.NotBefore,
			notAfter:           c.NotAfter,
			serialNumber:       c.SerialNumber,
			dnsNames:           c.DNSNames,
			subjectKeyID:       c.SubjectKeyID,
			authorityKeyID:     c.AuthorityKeyID,
			details:            &c.Details,
			key:                c.PublicKey,
			signatureAlgorithm: c.SignatureAlgorithm,
			issuerKey:          c.IssuerKey,
			fingerprint:        c.SHA256Fingerprint,
			issuerFingerprint:  issuer,
			issuerMatch:        "found in this machine's certificate stores",
		})
		// The issuers above it, each pointing at the next.
		for i, link := range c.Chain {
			next := ""
			if i+1 < len(c.Chain) {
				next = c.Chain[i+1].SHA256Fingerprint
			}
			key := link.PublicKey
			b.addX509(x509Certificate{
				name:               certificateName(link.Subject, nil, link.SHA256Fingerprint),
				subject:            link.Subject,
				issuer:             link.Issuer,
				notBefore:          link.NotBefore,
				notAfter:           link.NotAfter,
				serialNumber:       link.SerialNumber,
				subjectKeyID:       link.SubjectKeyID,
				authorityKeyID:     link.AuthorityKeyID,
				details:            &link.Details,
				key:                key,
				signatureAlgorithm: link.SignatureAlgorithm,
				issuerKey:          nextKey(c.Chain, i, &key, link.Root),
				fingerprint:        link.SHA256Fingerprint,
				issuerFingerprint:  next,
				issuerMatch:        "found in this machine's certificate stores",
			})
		}

		text := ref + " in " + c.Store + " (" + c.Owner + inContainer(c) + "); private key: " + c.KeyLocation + providerSuffix(c.KeyProvider)
		for _, service := range c.UsedBy {
			text += "; used by " + service.Service + " (named in " + service.Config + ")"
			switch service.Use {
			case hostreport.UseListening, hostreport.UseRunning:
				text += ", running"
			case hostreport.UseNotSeen:
				text += ", not running"
			}
		}
		if c.Expired {
			text += "; expired"
		}
		text += "; post-quantum: " + hostreport.AnswerWord(c.PostQuantum)
		host.Properties = append(host.Properties, Property{"clavesight:machine-certificate", text})
	}
}

// keyOrNone gives the public key a host report describes, or an empty one
// if the report has none. A key that could not be read comes with a
// "not read" reason instead, so a missing one means a damaged or
// hand-edited results file: the certificate is still listed, with nothing
// known about its key.
func keyOrNone(key *certinfo.PublicKeyReport) certinfo.PublicKeyReport {
	if key == nil {
		return certinfo.PublicKeyReport{}
	}
	return *key
}

// addCertificateFiles adds the certificates found in files by the disk
// search, or in the machine's other Windows certificate stores, and says
// on the machine where each is (clavesight:certificate-file, or
// clavesight:store-certificate). Their issuers are not looked for: they
// are an inventory.
func (b *builder) addCertificateFiles(files []hostreport.CertificateFile) {
	host := b.bom.Metadata.Component
	for _, c := range files {
		text := ""
		if c.NotRead != "" {
			text = c.Path + " (" + c.Owner + ", " + c.Format + "): not read: " + c.NotRead
		} else {
			ref := b.addX509(x509Certificate{
				name:               certificateName(c.Subject, nil, c.SHA256Fingerprint),
				subject:            c.Subject,
				issuer:             c.Issuer,
				notBefore:          c.NotBefore,
				notAfter:           c.NotAfter,
				serialNumber:       c.SerialNumber,
				key:                keyOrNone(c.PublicKey),
				signatureAlgorithm: c.SignatureAlgorithm,
				fingerprint:        c.SHA256Fingerprint,
			})
			text = ref + " in " + c.Path + " (" + c.Owner + ", " + c.Format + ")"
			if c.Store != "" {
				text = ref + " in Windows store " + c.Store + " (" + c.Path + ")"
			}
			if c.Expired {
				text += "; expired"
			}
		}
		if c.PrivateKey != "" {
			text += "; private key: " + c.PrivateKey
		}
		name := "clavesight:certificate-file"
		if c.Store != "" {
			name = "clavesight:store-certificate"
		}
		host.Properties = append(host.Properties, Property{name, text})
	}
}

// addKeyFiles adds the private key files found by the disk search, from
// their public part (the secret is never read): the kind of key, its
// size, and for SSH keys the public key's fingerprint.
func (b *builder) addKeyFiles(keys []hostreport.KeyFile) {
	host := b.bom.Metadata.Component
	for _, k := range keys {
		text := k.Path + " (" + k.Owner + ", " + k.Format
		if k.Encrypted != "" {
			text += ", password: " + k.Encrypted
		}
		text += ")"
		if k.Algorithm != "" && !strings.HasPrefix(k.Algorithm, "not known") {
			ref := b.addPublicKey(publicKey{
				ref: "private-key:" + k.Path, name: k.Path, id: k.SHA256Fingerprint,
				algorithm: k.Algorithm, bits: k.Bits, curve: k.Curve, private: true,
			})
			text = ref + " in " + text
		} else {
			text += ": the kind of key is not known without the password"
		}
		host.Properties = append(host.Properties, Property{"clavesight:key-file", text})
	}
}

// addSigningKeys adds the keys the package managers trust to sign
// packages, each as a public key, and says on the machine where each was
// found (clavesight:software-signing-key). A FreeBSD pkg key, of which
// only a fingerprint is kept, is a property only.
func (b *builder) addSigningKeys(keys []hostreport.SigningKey) {
	host := b.bom.Metadata.Component
	for _, k := range keys {
		places := []string{}
		for _, source := range k.TrustedBy {
			place := source.File
			if len(source.Repositories) > 0 {
				place += " (for " + strings.Join(source.Repositories, ", ") + ")"
			}
			places = append(places, place)
		}
		text := k.Manager + " key in " + strings.Join(places, "; ")
		if k.Algorithm != "" {
			name := k.Name
			if name == "" {
				name = k.Fingerprint
			}
			if k.Subkey {
				name = "signing subkey of " + name
			}
			id := k.Fingerprint
			if id == "" && len(k.TrustedBy) > 0 { // a pkg "pubkey" file: named by its file
				id = k.TrustedBy[0].File
			}
			ref := b.addPublicKey(publicKey{
				ref:  "signing-key:" + k.Manager + ":" + id,
				name: name, id: k.Fingerprint,
				algorithm: k.Algorithm, bits: k.Bits, curve: k.Curve, expires: k.Expires,
			})
			text = ref + ": " + text
		} else if k.Fingerprint != "" {
			text += ", SHA-256 fingerprint " + k.Fingerprint
		}
		switch {
		case k.Revoked:
			text += "; revoked"
		case k.Expired:
			text += "; expired"
		case k.NotRead != "":
			text += "; kind of key not known: " + k.NotRead
		}
		host.Properties = append(host.Properties, Property{"clavesight:software-signing-key", text})
	}
}

// addSecureBoot adds Secure Boot's state (clavesight:secure-boot) and its
// certificates and bare keys, each said on the machine with the list it
// is in (clavesight:secure-boot-key).
func (b *builder) addSecureBoot(s *hostreport.SecureBootReport) {
	if s == nil {
		return
	}
	host := b.bom.Metadata.Component
	state := s.State
	if s.Note != "" {
		state += " (" + s.Note + ")"
	}
	if s.RefusedHashes > 0 || s.RefusedCertificates > 0 {
		state += fmt.Sprintf("; refused (dbx): %d hashes, %d certificates", s.RefusedHashes, s.RefusedCertificates)
	}
	host.Properties = append(host.Properties, Property{"clavesight:secure-boot", state})
	for _, k := range s.Keys {
		text := ""
		switch {
		case k.NotRead != "":
			text = k.Variable + ": not read: " + k.NotRead
		case k.Kind == "RSA-2048":
			ref := b.addPublicKey(publicKey{
				ref: "secure-boot-key:" + k.SHA256Fingerprint, name: "Secure Boot " + k.Variable + " RSA key",
				id: k.SHA256Fingerprint, algorithm: "RSA", bits: keyOrNone(k.PublicKey).Bits,
			})
			text = ref + " in " + k.Variable
		default:
			ref := b.addX509(x509Certificate{
				name:               certificateName(k.Subject, nil, k.SHA256Fingerprint),
				subject:            k.Subject,
				issuer:             k.Issuer,
				notBefore:          k.NotBefore,
				notAfter:           k.NotAfter,
				serialNumber:       k.SerialNumber,
				key:                keyOrNone(k.PublicKey),
				signatureAlgorithm: k.SignatureAlgorithm,
				fingerprint:        k.SHA256Fingerprint,
			})
			text = ref + " in " + k.Variable
			if k.PastNotAfter {
				text += "; past its end date (firmware does not check)"
			}
		}
		if k.Owner != "" {
			text += "; owner " + k.Owner
		}
		host.Properties = append(host.Properties, Property{"clavesight:secure-boot-key", text})
	}
}

// addKernelKeys adds how Linux checks its modules
// (clavesight:kernel-module-signing) and the keys in its keyrings, each
// as a public key, said on the machine with its keyring
// (clavesight:kernel-key). The kernel does not show their sizes.
func (b *builder) addKernelKeys(k *hostreport.KernelKeysReport) {
	if k == nil {
		return
	}
	host := b.bom.Metadata.Component
	text := "kernel " + k.Kernel + ": module signatures " + k.ModuleSignatures
	if k.RequiredBy != "" {
		text += " (by " + k.RequiredBy + ")"
	}
	if k.Hash != "" {
		text += "; hash " + k.Hash
	}
	if k.Note != "" {
		text += "; " + k.Note
	}
	host.Properties = append(host.Properties, Property{"clavesight:kernel-module-signing", text})
	for _, key := range k.Keys {
		ref := b.addPublicKey(publicKey{
			ref: "kernel-key:" + key.Keyring + ":" + key.KeyID, name: key.Name, id: key.KeyID,
			algorithm: key.Algorithm, bits: key.Bits, curve: key.Curve,
		})
		host.Properties = append(host.Properties, Property{"clavesight:kernel-key", ref + " in " + key.Keyring})
	}
}

// nextKey is the key that signed link i of a chain: the next link's, its
// own for a root (which signs itself), or nil if the chain stops there.
func nextKey(chain []hostreport.CertificateLink, i int, own *certinfo.PublicKeyReport, root bool) *certinfo.PublicKeyReport {
	if root {
		return own
	}
	if i+1 >= len(chain) {
		return nil
	}
	key := chain[i+1].PublicKey
	return &key
}

// providerSuffix is ", provider" or nothing.
func providerSuffix(provider string) string {
	if provider == "" {
		return ""
	}
	return ", " + provider
}

// rootCertificate describes a trusted root for addX509.
func rootCertificate(root hostreport.TrustedRoot) x509Certificate {
	key := root.PublicKey
	return x509Certificate{
		name:               certificateName(root.Subject, nil, root.SHA256Fingerprint),
		subject:            root.Subject,
		issuer:             root.Subject, // self-signed
		notBefore:          root.NotBefore,
		notAfter:           root.NotAfter,
		key:                key,
		signatureAlgorithm: root.SignatureAlgorithm,
		issuerKey:          &key,
		fingerprint:        root.SHA256Fingerprint,
		serialNumber:       root.SerialNumber,
		subjectKeyID:       root.SubjectKeyID,
		details:            root.Details, // only for private roots (see hostscan.TrustedRoot)
	}
}

// libraryComponent describes one library found.
// linkedByText is how many programs and modules need a library, with the first
// ten: "3 programs or modules: /usr/bin/curl, ...". A popular library can
// have hundreds, so the full list is left to the JSON report.
func linkedByText(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	shown := paths
	if len(shown) > 10 {
		shown = shown[:10]
	}
	text := strconv.Itoa(len(paths)) + " programs or modules: " + strings.Join(shown, ", ")
	if len(paths) > len(shown) {
		text += ", ..."
	}
	return text
}

func libraryComponent(library hostreport.Library) Component {
	version := library.UpstreamVersion
	purl := ""
	properties := []Property{{"clavesight:path", library.Path}, {"clavesight:found-by", library.FoundBy}}
	if library.Package != nil {
		purl = library.Package.PURL
		properties = append(properties, Property{"clavesight:package", library.Package.Name + " " + library.Package.Version})
	}
	for _, capability := range library.Capabilities {
		properties = append(properties, Property{"clavesight:capability", capability})
	}
	if len(library.Primitives) > 0 {
		properties = append(properties, Property{"clavesight:primitives", strings.Join(library.Primitives, ", ")})
	}
	if text := linkedByText(library.LinkedBy); text != "" {
		properties = append(properties, Property{"clavesight:linked-by", text})
	}

	// The ref includes the package version where there is one, since that
	// is the more exact (RHEL changes the package without changing the
	// upstream version).
	refVersion := version
	if library.Package != nil {
		refVersion = library.Package.Version
	}
	if refVersion == "" {
		refVersion = "unknown"
	}
	return Component{
		Type:        "library",
		BOMRef:      "library:" + library.Path + "@" + refVersion,
		Name:        library.Name,
		Version:     version,
		Description: library.Description,
		Purl:        purl,
		Properties:  properties,
	}
}

// javaComponent describes one Java installation.
func javaComponent(j hostreport.Java) Component {
	properties := []Property{
		{"clavesight:path", j.Path},
		{"clavesight:found-by", j.FoundBy},
		{"clavesight:image-type", j.ImageType},
		{"clavesight:follows-crypto-policy", j.FollowsCryptoPolicy},
	}
	purl := ""
	if j.Package != nil {
		purl = j.Package.PURL
		properties = append(properties, Property{"clavesight:package", j.Package.Name + " " + j.Package.Version})
	}
	if j.CryptoPolicyHow != "" {
		properties = append(properties, Property{"clavesight:crypto-policy-how", j.CryptoPolicyHow})
	}
	if j.TrustStore != "" { // its list of trusted CAs, as named in the host's clavesight:trust-store properties
		properties = append(properties, Property{"clavesight:trust-store", j.TrustStore})
	}
	for _, capability := range j.Capabilities {
		properties = append(properties, Property{"clavesight:capability", capability})
	}
	if j.CapabilitiesNote != "" {
		properties = append(properties, Property{"clavesight:capabilities-note", j.CapabilitiesNote})
	}
	if len(j.Primitives) > 0 {
		properties = append(properties, Property{"clavesight:primitives", strings.Join(j.Primitives, ", ")})
	}
	for _, file := range j.SettingsFiles {
		properties = append(properties, Property{"clavesight:settings-file", file})
	}
	for i, provider := range j.Providers {
		properties = append(properties, Property{"clavesight:security-provider", fmt.Sprintf("%d. %s", i+1, provider)})
	}
	properties = append(properties,
		Property{"clavesight:tls-disabled-algorithms", strings.Join(j.TLSDisabledAlgorithms, ", ")},
		Property{"clavesight:certpath-disabled-algorithms", strings.Join(j.CertPathDisabledAlgorithms, ", ")})
	for _, check := range j.Checks {
		text := check.Name + ": " + check.Status
		if check.Detail != "" {
			text += " (" + check.Detail + ")"
		}
		properties = append(properties, Property{"clavesight:check", text})
	}

	refVersion := j.Version
	if j.Package != nil {
		refVersion = j.Package.Version
	}
	if refVersion == "" {
		refVersion = "unknown"
	}
	return Component{
		Type:        "framework",
		BOMRef:      "java:" + j.Path + "@" + refVersion,
		Name:        strings.TrimSpace("Java " + j.ImageType),
		Version:     j.Version,
		Description: j.Vendor,
		Purl:        purl,
		Properties:  properties,
	}
}

// goComponent describes one Go program.
func goComponent(g hostreport.GoProgram) Component {
	properties := []Property{
		{"clavesight:path", g.Path},
		{"clavesight:go-version", g.GoVersion},
		{"clavesight:uses-crypto-tls", fmt.Sprint(g.UsesTLS)},
	}
	if g.MainModule != "" {
		properties = append(properties, Property{"clavesight:main-module", strings.TrimSpace(g.MainModule + " " + g.Version)})
	}
	if g.Package != nil {
		properties = append(properties, Property{"clavesight:package", g.Package.Name + " " + g.Package.Version})
	}
	if g.DefaultGODEBUG != "" {
		properties = append(properties, Property{"clavesight:default-godebug", g.DefaultGODEBUG})
	}
	for _, module := range g.CryptoModules {
		properties = append(properties, Property{"clavesight:crypto-module", module})
	}
	for _, capability := range g.Capabilities {
		properties = append(properties, Property{"clavesight:capability", capability})
	}
	if len(g.Primitives) > 0 {
		properties = append(properties, Property{"clavesight:primitives", strings.Join(g.Primitives, ", ")})
	}
	for _, check := range g.Checks {
		text := check.Name + ": " + check.Status + " (" + check.Setting + ")"
		properties = append(properties, Property{"clavesight:check", text})
	}
	purl := ""
	if g.Package != nil {
		purl = g.Package.PURL
	}
	return Component{
		Type:       "application",
		BOMRef:     "go:" + g.Path + "@" + g.GoVersion,
		Name:       baseName(g.Path),
		Version:    g.Version,
		Purl:       purl,
		Properties: properties,
	}
}

// dotNetComponent describes one .NET Framework program that stays below
// TLS 1.3.
func dotNetComponent(d hostreport.DotNetProgram) Component {
	properties := []Property{
		{"clavesight:path", d.Path},
		{"clavesight:built-for", ".NET Framework " + d.Target},
		{"clavesight:why", d.Why},
	}
	return Component{
		Type:       "application",
		BOMRef:     "dotnet:" + d.Path,
		Name:       baseName(d.Path),
		Properties: properties,
	}
}

// baseName gives the last part of a path, from Windows (C:\x\y.exe) or
// anywhere else (/usr/bin/y): a results file made on one system may be
// turned into a CBOM on another, so filepath.Base is not enough.
func baseName(path string) string {
	return path[strings.LastIndexAny(path, `/\`)+1:]
}

// javaLibraryComponent describes one library inside a Java archive.
func javaLibraryComponent(l hostreport.JavaLibrary) Component {
	where := l.Archive
	if l.Inside != "" {
		where += "!" + l.Inside
	}
	properties := []Property{{"clavesight:archive", where}, {"clavesight:identified-by", l.IdentifiedBy}}
	if l.Artifact != "" {
		properties = append(properties, Property{"clavesight:artifact", l.Artifact})
	}
	if l.Package != nil {
		properties = append(properties, Property{"clavesight:package", l.Package.Name + " " + l.Package.Version})
	}
	for _, capability := range l.Capabilities {
		properties = append(properties, Property{"clavesight:capability", capability})
	}
	version := l.Version
	if version == "" {
		version = "unknown"
	}
	return Component{
		Type:       "library",
		BOMRef:     "jar:" + where + "@" + version,
		Name:       l.Name,
		Version:    l.Version,
		Purl:       l.PURL,
		Properties: properties,
	}
}

// addCryptoPolicy adds what the crypto policy allows, as protocol
// components pointing at algorithm components.
func (b *builder) addCryptoPolicy(policy *hostreport.CryptoPolicy) {
	allowedBy := " (allowed by crypto policy " + policy.Name + ")"
	source := []Property{{"clavesight:source", "crypto policy " + policy.Name + ": " + strings.Join(policy.Files, ", ")}}

	tlsRefs := []string{}
	for _, g := range policy.TLSGroups {
		tlsRefs = append(tlsRefs, b.addAlgorithm(algorithm{name: g.Name, role: roleKeyExchange, primitives: g.Primitives}))
	}
	for _, s := range policy.TLSSignatureSchemes {
		tlsRefs = append(tlsRefs, b.addAlgorithm(algorithm{name: s.Name, role: roleSignature, primitives: s.Primitives}))
	}
	for _, version := range policy.TLSVersions {
		properties := append([]Property{}, source...)
		if policy.TLSGroupsNote != "" {
			properties = append(properties, Property{"clavesight:note", "groups " + policy.TLSGroupsNote})
		}
		b.add(Component{
			Type:   "cryptographic-asset",
			BOMRef: "protocol:crypto-policy:" + version.Name,
			Name:   version.Name + allowedBy,
			CryptoProperties: &CryptoProperties{
				AssetType: "protocol",
				ProtocolProperties: &ProtocolProperties{
					Type:                       "tls",
					Version:                    strings.TrimPrefix(version.Name, "TLS "),
					RelatedCryptographicAssets: related(tlsRefs),
				},
			},
			Properties: properties,
		})
	}

	sshRefs := []string{}
	for _, kex := range policy.SSHServerKeyExchange {
		sshRefs = append(sshRefs, b.addAlgorithm(algorithm{name: kex.Name, role: roleKeyExchange, primitives: kex.Primitives}))
	}
	for _, key := range policy.SSHServerHostKeys {
		sshRefs = append(sshRefs, b.addAlgorithm(algorithm{name: key.Name, role: roleSignature, primitives: key.Primitives}))
	}
	if len(sshRefs) > 0 {
		b.add(Component{
			Type:   "cryptographic-asset",
			BOMRef: "protocol:crypto-policy:SSH server",
			Name:   "SSH server" + allowedBy,
			CryptoProperties: &CryptoProperties{
				AssetType: "protocol",
				ProtocolProperties: &ProtocolProperties{
					Type:                       "ssh",
					Version:                    "2.0",
					RelatedCryptographicAssets: related(sshRefs),
				},
			},
			Properties: source,
		})
	}
}

// packageComponent describes another cryptography package, or on Windows
// an installed program with cryptography of its own. Windows programs have
// no purl, so their bom-ref is "package:windows:<name>@<version>".
func packageComponent(p hostreport.Package) Component {
	ref := "package:" + p.PURL
	if p.PURL == "" {
		ref = "package:" + p.Manager + ":" + p.Name + "@" + p.Version
	}
	properties := []Property{{"clavesight:package-manager", p.Manager}}
	component := Component{Type: "library", BOMRef: ref, Name: p.Name, Version: p.Version, Purl: p.PURL, Properties: properties}
	if p.Manager == "windows" {
		component.Type = "application"
	}
	if p.Publisher != "" {
		component.Publisher = p.Publisher
	}
	return component
}

// windowsFileComponent describes one of Windows' cryptography files. CNG's
// algorithm list goes on bcryptprimitives.dll, which holds them.
func windowsFileComponent(f hostreport.WindowsFile, w *hostreport.WindowsCrypto) Component {
	properties := []Property{{"clavesight:found-by", "Windows system file"}, {"clavesight:role", f.Role}}
	if f.Name == "bcryptprimitives.dll" {
		names := []string{}
		for _, a := range w.CNGAlgorithms {
			names = append(names, a.Name+" ("+a.Kind+")")
		}
		properties = append(properties, Property{"clavesight:cng-algorithms", strings.Join(names, ", ")})
		for _, capability := range w.Capabilities {
			properties = append(properties, Property{"clavesight:capability", capability})
		}
	}
	return Component{
		Type: "library", BOMRef: "library:" + f.Path + "@" + f.Version,
		Name: f.Name, Version: f.Version, Description: f.Description, Publisher: "Microsoft Corporation",
		Properties: properties,
	}
}

// addSChannel adds what SChannel allows: one protocol component per TLS
// version enabled for servers or clients ("protocol:schannel:TLS 1.3"),
// listing the usable cipher suites for that version and pointing at the
// same algorithm components a network scan uses, so what Windows allows
// and what a Windows server offers can be compared.
func (b *builder) addSChannel(s *hostreport.SChannel) {
	usable := func(e hostreport.SChannelEntry) bool {
		return e.Status == "enabled" || e.Status == "only if an application asks for it"
	}

	refs := []string{}
	for _, g := range s.Groups {
		if usable(g) {
			refs = append(refs, b.addAlgorithm(algorithm{name: g.Name, role: roleKeyExchange, primitives: g.Primitives}))
		}
	}
	for _, scheme := range s.SignatureSchemes {
		if usable(scheme) {
			refs = append(refs, b.addAlgorithm(algorithm{name: scheme.Name, role: roleSignature, primitives: scheme.Primitives}))
		}
	}

	// The versions on for either side, in order, with what each side has.
	sides := map[string][]string{}
	order := []string{}
	for _, p := range s.Protocols {
		if !usable(p) || !strings.HasPrefix(p.Name, "TLS ") {
			continue
		}
		if sides[p.Name] == nil {
			order = append(order, p.Name)
		}
		sides[p.Name] = append(sides[p.Name], p.Side+": "+p.Status+" ("+p.Setting+")")
	}
	source := Property{"clavesight:source", "SChannel settings in the registry (Windows build " + fmt.Sprint(s.WindowsBuild) + ")"}
	for _, version := range order {
		suites := []CipherSuite{}
		properties := []Property{source}
		for _, side := range sides[version] {
			properties = append(properties, Property{"clavesight:schannel-side", side})
		}
		for _, suite := range s.CipherSuites {
			isTLS13 := !strings.Contains(suite.Name, "_WITH_")
			if !usable(suite) || isTLS13 != (version == "TLS 1.3") {
				continue
			}
			cs := CipherSuite{Name: suite.Name, Algorithms: b.addSuiteAlgorithms(suite.Name, suite.Primitives)}
			if _, id, _, found := tlsreport.CipherSuiteByName(suite.Name); found {
				cs.Identifiers = suiteIdentifiers(fmt.Sprintf("0x%04X", id))
			}
			suites = append(suites, cs)
			if suite.Status != "enabled" {
				properties = append(properties, Property{"clavesight:cipher-suite", suite.Name + ": " + suite.Status})
			}
		}
		b.add(Component{
			Type:   "cryptographic-asset",
			BOMRef: "protocol:schannel:" + version,
			Name:   version + " (allowed by SChannel)",
			CryptoProperties: &CryptoProperties{
				AssetType: "protocol",
				ProtocolProperties: &ProtocolProperties{
					Type:                       "tls",
					Version:                    strings.TrimPrefix(version, "TLS "),
					CipherSuites:               suites,
					RelatedCryptographicAssets: related(refs),
				},
			},
			Properties: properties,
		})
	}
}

// orNoneText shows "(none)" for an empty value.
func orNoneText(value string) string {
	if value == "" {
		return "(none)"
	}
	return value
}

// The post-quantum key exchanges a component can provide. Only the one
// every such TLS stack has is claimed (X25519MLKEM768: OpenSSL 3.5,
// LibreSSL 4.3, GnuTLS 3.8.8, NSS 3.105, Java 27, Go 1.24), and for libssh 0.12 its two
// post-quantum SSH key exchanges.
var (
	providedTLSGroups = []string{"X25519MLKEM768"}
	providedSSHKex    = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512"}
)

// addProvides links each library, Java and Go program that implements a
// post-quantum key exchange to that algorithm's component, with the
// standard CycloneDX "provides". It says what the component can do, not
// whether the machine lets it (that is the readiness report's job).
func (b *builder) addProvides(report *hostreport.Report) {
	tlsGroups := func() []string {
		refs := []string{}
		for _, name := range providedTLSGroups {
			canonical, primitives, _ := tlsreport.GroupByName(name)
			refs = append(refs, b.addAlgorithm(algorithm{name: canonical, role: roleKeyExchange, primitives: primitives}))
		}
		return refs
	}
	for _, library := range report.Libraries {
		if !slices.Contains(library.Capabilities, "ML-KEM") {
			continue
		}
		switch library.Name {
		case "OpenSSL", "LibreSSL", "GnuTLS", "NSS":
			b.provides(libraryComponent(library).BOMRef, tlsGroups()...)
		case "libssh":
			refs := []string{}
			for _, name := range providedSSHKex {
				refs = append(refs, b.addAlgorithm(algorithm{name: name, role: roleKeyExchange, primitives: sshreport.KeyExchangePrimitives(name)}))
			}
			b.provides(libraryComponent(library).BOMRef, refs...)
		}
	}
	for _, j := range report.Java {
		if slices.Contains(j.Capabilities, hostreport.JavaTLSMLKEM) {
			b.provides(javaComponent(j).BOMRef, tlsGroups()...)
		}
	}
	for _, g := range report.GoPrograms {
		if slices.Contains(g.Primitives, "Go-TLS-ML-KEM") {
			b.provides(goComponent(g).BOMRef, tlsGroups()...)
		}
	}
}

// addDiskEncryption adds each encrypted volume as a "protocol" of type
// other, pointing at its data cipher.
func (b *builder) addDiskEncryption(d *hostreport.DiskEncryption) {
	for _, v := range d.Volumes {
		refs := []string{}
		if v.Algorithm != "" {
			refs = append(refs, b.addAlgorithm(algorithm{name: v.Algorithm, role: roleEncryption, primitives: v.Primitives}))
		}
		properties := []Property{}
		for _, m := range v.Unlock {
			text := m.Type + ": public-key " + m.PublicKey
			if m.Detail != "" {
				text += " (" + m.Detail + ")"
			}
			properties = append(properties, Property{"clavesight:disk-unlock", text})
		}
		if v.Unprotected {
			properties = append(properties, Property{"clavesight:note", "protection is off: the key is stored on the disk"})
		}
		if v.Unread != "" {
			properties = append(properties, Property{"clavesight:note", v.Unread})
		}
		b.add(Component{
			Type:   "cryptographic-asset",
			BOMRef: "protocol:disk:" + v.Device,
			Name:   v.Format + " encrypted volume " + v.Device,
			CryptoProperties: &CryptoProperties{
				AssetType:          "protocol",
				ProtocolProperties: &ProtocolProperties{Type: "other", RelatedCryptographicAssets: related(refs)},
			},
			Properties: properties,
		})
	}
}

// addVPN adds a protocol component for each IPsec connection and WireGuard
// tunnel in the machine's VPN settings, pointing at the key exchanges it
// allows. An IPsec key exchange is the same component a network scan of
// IKE gives (ML-KEM as an additional key exchange, as the scan tests it).
// The proposals as written are kept in a property, so nothing is lost.
func (b *builder) addVPN(v *hostreport.VPNSettings) {
	for _, c := range v.IPsec {
		classical, mlkem := []ikereport.AlgorithmReport{}, []ikereport.AlgorithmReport{}
		for _, a := range c.KeyExchange {
			if a.ID >= 35 && a.ID <= 37 {
				mlkem = append(mlkem, a)
			} else {
				classical = append(classical, a)
			}
		}
		transforms := b.ikeTransforms(nil, nil, nil, classical, mlkem)
		refs := []string{}
		for _, k := range transforms.KeyExchange {
			refs = append(refs, k.Algorithm)
		}
		properties := []Property{{"clavesight:source", c.File}, {"clavesight:ike-version", c.IKEVersion},
			{"clavesight:ike-proposals", c.Proposals}}
		if c.Proposals == "" {
			properties[2].Value = "not set: " + c.Software + "'s default proposals"
		}
		if c.ProposalsSetIn != "" && c.ProposalsSetIn != c.File {
			properties = append(properties, Property{"clavesight:ike-proposals-set-in", c.ProposalsSetIn})
		}
		for _, esp := range c.ESPProposals {
			properties = append(properties, Property{"clavesight:esp-proposals", esp})
		}
		version := "2"
		if c.IKEVersion == "IKEv1" {
			version = "1"
		}
		protocol := &ProtocolProperties{Type: "ike", Version: version, RelatedCryptographicAssets: related(refs)}
		if version == "2" && len(transforms.KeyExchange) > 0 {
			protocol.IKEv2TransformTypes = transforms
		}
		b.add(Component{
			Type:   "cryptographic-asset",
			BOMRef: "protocol:ipsec:" + c.File + ":" + c.Name,
			Name:   c.Software + " connection " + c.Name,
			CryptoProperties: &CryptoProperties{
				AssetType:          "protocol",
				ProtocolProperties: protocol,
			},
			Properties: properties,
		})
	}
	for _, t := range v.WireGuard {
		refs := []string{}
		for _, a := range t.KeyExchange {
			refs = append(refs, b.addAlgorithm(algorithm{name: a.Name, role: roleKeyExchange, primitives: a.Primitives}))
		}
		properties := []Property{{"clavesight:source", t.File + " (" + t.Source + ")"},
			{"clavesight:wireguard-peers", strconv.Itoa(t.Peers)},
			{"clavesight:wireguard-peers-with-preshared-key", strconv.Itoa(t.PeersWithPresharedKey)}}
		b.add(Component{
			Type:   "cryptographic-asset",
			BOMRef: "protocol:wireguard:" + t.File,
			Name:   "WireGuard tunnel " + t.Name,
			CryptoProperties: &CryptoProperties{
				AssetType:          "protocol",
				ProtocolProperties: &ProtocolProperties{Type: "other", RelatedCryptographicAssets: related(refs)},
			},
			Properties: properties,
		})
	}
}

// addSSHServers adds, for each OpenSSH server, a protocol component pointing
// at the algorithms its own sshd_config allows and the host keys it holds.
// (Names that come from the crypto policy are added with the policy.)
func (b *builder) addSSHServers(servers []hostreport.SSHServer, verdicts *judgement.Report) {
	for _, server := range servers {
		refs := []string{}
		for _, kex := range server.KeyExchange {
			refs = append(refs, b.addAlgorithm(algorithm{name: kex.Name, role: roleKeyExchange, primitives: kex.Primitives}))
		}
		for _, key := range server.HostKeyAlgorithms {
			refs = append(refs, b.addAlgorithm(algorithm{name: key.Name, role: roleSignature, primitives: key.Primitives}))
		}
		refs = append(refs, b.addHostSSHSymmetric(server.Ciphers, server.MACs)...)
		for _, key := range server.HostKeys {
			if key.Type == "" {
				continue
			}
			name := key.Kind
			if key.Bits > 0 {
				name += " " + strconv.Itoa(key.Bits)
			}
			if key.Curve != "" {
				name += " " + key.Curve
			}
			refs = append(refs, b.addAlgorithm(algorithm{name: name, role: roleSignature, primitives: key.Algorithm.Primitives}))
		}
		refs = append(refs, b.addAuthorityKeys(server.UserCAKeys)...)
		for _, cert := range server.HostCertificates {
			if cert.Note != "" {
				continue
			}
			refs = append(refs,
				b.addAlgorithm(algorithm{name: keyAlgorithmName(cert.KeyKind, cert.Bits, cert.Curve), role: roleSignature,
					primitives: cert.Key.Primitives}),
				b.addAlgorithm(algorithm{name: keyAlgorithmName(cert.AuthorityKind, cert.AuthorityBits, cert.AuthorityCurve), role: roleSignature,
					primitives: cert.Authority.Primitives}))
		}
		if len(refs) == 0 {
			continue
		}
		b.add(Component{
			Type:   "cryptographic-asset",
			BOMRef: "protocol:sshd:" + server.Path,
			Name:   "SSH server (" + server.Path + ")",
			CryptoProperties: &CryptoProperties{
				AssetType: "protocol",
				ProtocolProperties: &ProtocolProperties{
					Type:                       "ssh",
					Version:                    "2.0",
					RelatedCryptographicAssets: related(refs),
				},
			},
			Properties: append([]Property{{"clavesight:source", strings.Join(server.Files, ", ")}},
				authorizedKeyProperties(server.AuthorizedKeys, verdicts)...),
		})
	}
}

// authorizedKeyProperties says what can log in to an SSH server, as the
// report does: the keys counted by kind
// (clavesight:ssh-authorized-keys), and only the poor ones by user
// (clavesight:ssh-poor-authorized-keys) and the certificate authorities
// (clavesight:ssh-authorized-authority).
func authorizedKeyProperties(a *hostreport.AuthorizedKeys, verdicts *judgement.Report) []Property {
	if a == nil || (a.Keys == 0 && a.NotRead == 0) {
		return nil
	}
	counts := []string{}
	for _, kind := range a.Kinds {
		counts = append(counts, fmt.Sprintf("%d %s", kind.Count, kind.Key))
	}
	summary := wording.Count(a.Keys, "key") + " for " + wording.Count(a.Users, "user")
	if len(counts) > 0 {
		summary += ": " + strings.Join(counts, ", ")
	}
	if a.NotRead > 0 {
		summary += "; the files of " + wording.Count(a.NotRead, "user") + " not read"
	}
	properties := []Property{{"clavesight:ssh-authorized-keys", summary}}
	for _, k := range a.PoorKeys(verdicts) {
		properties = append(properties, Property{"clavesight:ssh-poor-authorized-keys",
			fmt.Sprintf("%s: %d %s in %s", k.User, len(k.Lines), k.Key, k.File)})
	}
	for _, k := range a.Authorities {
		properties = append(properties, Property{"clavesight:ssh-authorized-authority",
			fmt.Sprintf("%s: %s in %s line %d", k.User, k.Key, k.File, k.Line)})
	}
	return properties
}

// addSSHClients adds, for each OpenSSH client, a protocol component pointing
// at the key exchanges its own ssh_config allows. (Names that come from the
// crypto policy are added with the policy.)
func (b *builder) addSSHClients(clients []hostreport.SSHClient) {
	for _, client := range clients {
		refs := []string{}
		for _, kex := range client.KeyExchange {
			refs = append(refs, b.addAlgorithm(algorithm{name: kex.Name, role: roleKeyExchange, primitives: kex.Primitives}))
		}
		refs = append(refs, b.addHostSSHSymmetric(client.Ciphers, client.MACs)...)
		refs = append(refs, b.addAuthorityKeys(client.HostAuthorities)...)
		if len(refs) == 0 {
			continue
		}
		b.add(Component{
			Type:   "cryptographic-asset",
			BOMRef: "protocol:ssh-client:" + client.Path,
			Name:   "SSH client (" + client.Path + ")",
			CryptoProperties: &CryptoProperties{
				AssetType: "protocol",
				ProtocolProperties: &ProtocolProperties{
					Type:                       "ssh",
					Version:                    "2.0",
					RelatedCryptographicAssets: related(refs),
				},
			},
			Properties: []Property{{"clavesight:source", strings.Join(client.Files, ", ")}},
		})
	}
}

// addHostSSHSymmetric adds the ciphers and MACs an SSH server's or
// client's settings allow, as the same components a network scan of an SSH
// server gives (see addSSHSymmetric), and gives their references.
func (b *builder) addHostSSHSymmetric(ciphers, macs []hostreport.Algorithm) []string {
	refs := []string{}
	for _, list := range []struct {
		kind, role string
		algorithms []hostreport.Algorithm
	}{
		{"encryption", roleEncryption, ciphers},
		{"mac", roleMAC, macs},
	} {
		for _, a := range list.algorithms {
			refs = append(refs, b.addAlgorithm(algorithm{
				ref:  "algorithm:ssh-" + list.kind + ":" + a.Name,
				name: a.Name, role: list.role, primitives: a.Primitives,
			}))
		}
	}
	return refs
}

// addAuthorityKeys adds the certificate authority keys a server or client
// trusts as signature algorithm components, and gives their references.
func (b *builder) addAuthorityKeys(keys []hostreport.SSHAuthorityKey) []string {
	refs := []string{}
	for _, key := range keys {
		if key.Note != "" {
			continue
		}
		refs = append(refs, b.addAlgorithm(algorithm{name: keyAlgorithmName(key.Kind, key.Bits, key.Curve), role: roleSignature,
			primitives: key.Algorithm.Primitives}))
	}
	return refs
}

// inContainer is ", in <container>" for a certificate in a running container.
func inContainer(c hostreport.MachineCertificate) string {
	if c.Container == "" {
		return ""
	}
	return ", in " + c.Container
}
