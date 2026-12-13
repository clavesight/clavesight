package cbom

// This file builds a CBOM from a host report ("clavesight host -cbom"): a
// scan of the machine clavesight ran on.
//
//   - The CBOM's subject (metadata.component) is the machine, as a
//     component of type "operating-system", with its name, operating
//     system and version. FIPS mode, the crypto policy's name and
//     openssl.cnf facts are its properties.
//   - Each cryptographic library found is a component of type "library",
//     with its version, its package identifier (purl) if it came from a
//     package, and its classification. bom-ref "library:<path>@<version>",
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

	"github.com/clavesight/clavesight/host/hostscan"
	"github.com/clavesight/clavesight/host/java"
	"github.com/clavesight/clavesight/protocols/ikescan"
	"github.com/clavesight/clavesight/protocols/sshscan"
	"github.com/clavesight/clavesight/protocols/tlsscan"
)

// BuildHost makes a CycloneDX CBOM from one host report.
func BuildHost(report *hostscan.Report) *BOM {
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
	b.addSSHServers(report.SSHServers)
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
	b.addFindings(report.NonCompliant, report.NotCoveredByPolicy, report.Notes, report.Problems)
	b.addPolicy(report.Policy)
	return b.bom
}

// hostComponent describes the scanned machine.
func hostComponent(report *hostscan.Report) *Component {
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
	properties = append(properties, readinessProperties(report.PQReadiness)...)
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
// certificate component for each root that needs attention (non-compliant,
// not covered by the policy, or not a CA) or was added locally. The rest
// are left out: they are long lists, mostly the same on every machine, and
// the JSON report has them all.
//
// The certificate component holds only facts about the certificate, so
// the environment CBOM can share it between hosts (and, later, with the
// servers whose chains lead to it); which store holds it on this machine
// goes in a clavesight:trusted-root property of the host.
func (b *builder) addTrustStores(report *hostscan.Report) {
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
			key := root.PublicKey
			attention := key.Classification == "non-compliant" || key.Classification == "unclassified" || root.NotACA
			if !attention && root.Source == hostscan.SourceDistribution {
				continue
			}
			ref := b.addX509(rootCertificate(root))
			text := ref + " in " + store.Path
			switch root.Source {
			case hostscan.SourceAddedLocally:
				text += "; added locally from " + root.AddedFrom
			case hostscan.SourceGroupPolicy, hostscan.SourceActiveDirectory:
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
// service uses it and whether that service was running. For information:
// nothing here changes a readiness answer.
func (b *builder) addMachineCertificates(certificates []hostscan.MachineCertificate) {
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
			signatureClass:     c.SignatureClass,
			signatureReason:    c.SignatureReason,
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
				signatureClass:     link.SignatureClass,
				signatureReason:    link.SignatureReason,
				fingerprint:        link.SHA256Fingerprint,
				issuerFingerprint:  next,
				issuerMatch:        "found in this machine's certificate stores",
			})
		}

		text := ref + " in " + c.Store + " (" + c.Owner + inContainer(c) + "); private key: " + c.KeyLocation + providerSuffix(c.KeyProvider)
		for _, service := range c.UsedBy {
			text += "; used by " + service.Service + " (named in " + service.Config + ")"
			switch service.Use {
			case hostscan.UseListening, hostscan.UseRunning:
				text += ", running"
			case hostscan.UseNotSeen:
				text += ", not running"
			}
		}
		if c.Expired {
			text += "; expired"
		}
		text += "; post-quantum: " + hostscan.AnswerWord(c.PostQuantum)
		host.Properties = append(host.Properties, Property{"clavesight:machine-certificate", text})
	}
}

// nextKey is the key that signed link i of a chain: the next link's, its
// own for a root (which signs itself), or nil if the chain stops there.
func nextKey(chain []hostscan.CertificateLink, i int, own *tlsscan.PublicKeyReport, root bool) *tlsscan.PublicKeyReport {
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

// rootCertificate describes a trusted root for addX509. Its signature is
// left unclassified: a root's own signature is not relied on.
func rootCertificate(root hostscan.TrustedRoot) x509Certificate {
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

func libraryComponent(library hostscan.Library) Component {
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
	properties = append(properties, classificationProperties(library.Classification, library.Reason)...)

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
func javaComponent(j hostscan.Java) Component {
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
	properties = append(properties, classificationProperties(j.Classification, j.Reason)...)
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
		if check.Classification != "" {
			text += "; " + check.Classification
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
func goComponent(g hostscan.GoProgram) Component {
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
	properties = append(properties, classificationProperties(g.Classification, g.Reason)...)
	for _, check := range g.Checks {
		text := check.Name + ": " + check.Status + " (" + check.Setting + ")"
		if check.Classification != "" {
			text += "; " + check.Classification
		}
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
func dotNetComponent(d hostscan.DotNetProgram) Component {
	properties := []Property{
		{"clavesight:path", d.Path},
		{"clavesight:built-for", ".NET Framework " + d.Target},
		{"clavesight:why", d.Why},
	}
	properties = append(properties, classificationProperties(d.Classification, d.Reason)...)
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
func javaLibraryComponent(l hostscan.JavaLibrary) Component {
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
func (b *builder) addCryptoPolicy(policy *hostscan.CryptoPolicy) {
	allowedBy := " (allowed by crypto policy " + policy.Name + ")"
	source := []Property{{"clavesight:source", "crypto policy " + policy.Name + ": " + strings.Join(policy.Files, ", ")}}

	tlsRefs := []string{}
	for _, g := range policy.TLSGroups {
		tlsRefs = append(tlsRefs, b.addAlgorithm(algorithm{name: g.Name, role: roleKeyExchange, primitives: g.Primitives,
			classification: g.Classification, reason: g.Reason}))
	}
	for _, s := range policy.TLSSignatureSchemes {
		tlsRefs = append(tlsRefs, b.addAlgorithm(algorithm{name: s.Name, role: roleSignature, primitives: s.Primitives,
			classification: s.Classification, reason: s.Reason}))
	}
	for _, version := range policy.TLSVersions {
		properties := append(classificationProperties(version.Classification, version.Reason), source...)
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
		sshRefs = append(sshRefs, b.addAlgorithm(algorithm{name: kex.Name, role: roleKeyExchange, primitives: kex.Primitives,
			classification: kex.Classification, reason: kex.Reason}))
	}
	for _, key := range policy.SSHServerHostKeys {
		sshRefs = append(sshRefs, b.addAlgorithm(algorithm{name: key.Name, role: roleSignature, primitives: key.Primitives,
			classification: key.Classification, reason: key.Reason}))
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
func packageComponent(p hostscan.Package) Component {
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
func windowsFileComponent(f hostscan.WindowsFile, w *hostscan.WindowsCrypto) Component {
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
func (b *builder) addSChannel(s *hostscan.SChannel) {
	usable := func(e hostscan.SChannelEntry) bool {
		return e.Status == "enabled" || e.Status == "only if an application asks for it"
	}

	refs := []string{}
	for _, g := range s.Groups {
		if usable(g) {
			refs = append(refs, b.addAlgorithm(algorithm{name: g.Name, role: roleKeyExchange, primitives: g.Primitives,
				classification: g.Classification, reason: g.Reason}))
		}
	}
	for _, scheme := range s.SignatureSchemes {
		if usable(scheme) {
			refs = append(refs, b.addAlgorithm(algorithm{name: scheme.Name, role: roleSignature, primitives: scheme.Primitives,
				classification: scheme.Classification, reason: scheme.Reason}))
		}
	}

	// The versions on for either side, in order, with what each side has.
	sides := map[string][]string{}
	order := []string{}
	classification := map[string]hostscan.SChannelEntry{}
	for _, p := range s.Protocols {
		if !usable(p) || !strings.HasPrefix(p.Name, "TLS ") {
			continue
		}
		if sides[p.Name] == nil {
			order = append(order, p.Name)
			classification[p.Name] = p
		}
		sides[p.Name] = append(sides[p.Name], p.Side+": "+p.Status+" ("+p.Setting+")")
	}
	source := Property{"clavesight:source", "SChannel settings in the registry (Windows build " + fmt.Sprint(s.WindowsBuild) + ")"}
	for _, version := range order {
		suites := []CipherSuite{}
		v := classification[version]
		properties := append(classificationProperties(v.Classification, v.Reason), source)
		for _, side := range sides[version] {
			properties = append(properties, Property{"clavesight:schannel-side", side})
		}
		for _, suite := range s.CipherSuites {
			isTLS13 := !strings.Contains(suite.Name, "_WITH_")
			if !usable(suite) || isTLS13 != (version == "TLS 1.3") {
				continue
			}
			cs := CipherSuite{Name: suite.Name, Algorithms: b.addSuiteAlgorithms(suite.Name, suite.Primitives)}
			if _, id, _, found := tlsscan.CipherSuiteByName(suite.Name); found {
				cs.Identifiers = suiteIdentifiers(fmt.Sprintf("0x%04X", id))
			}
			suites = append(suites, cs)
			text := classText(suite.Classification, suite.Reason)
			if suite.Status != "enabled" {
				text += "; " + suite.Status
			}
			properties = append(properties, Property{"clavesight:cipher-suite", suite.Name + ": " + text})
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

// readinessProperties describes the post-quantum readiness summary: the
// answer for TLS and for SSH, and one property per part. CycloneDX has no
// field for this, so these are clavesight's own properties; the standard
// way for a CBOM tool to reach the same answer is to follow each library's
// "provides" links to algorithms and their nistQuantumSecurityLevel (see
// addProvides), which cannot show FIPS mode or the crypto policy.
func readinessProperties(r *hostscan.PQReadiness) []Property {
	if r == nil {
		return nil
	}
	properties := []Property{{"clavesight:pq-readiness-tls", r.TLS}, {"clavesight:pq-readiness-ssh", r.SSH}}
	if r.Certificates != "" {
		properties = append(properties, Property{"clavesight:pq-readiness-certificates", r.Certificates})
	}
	if r.DataAtRest != "" {
		properties = append(properties, Property{"clavesight:pq-readiness-data-at-rest", r.DataAtRest})
	}
	if r.VPN != "" {
		properties = append(properties, Property{"clavesight:pq-readiness-vpn", r.VPN})
	}
	for _, part := range r.Parts {
		text := part.Protocol + ": " + part.What + ": " + hostscan.AnswerWord(part.PostQuantum) + " (" + part.Why + ")"
		if part.Path != "" {
			text += " at " + part.Path
		}
		if part.In != "" {
			text += " in " + part.In
		}
		if part.Use != "" {
			text += " [" + part.Use
			if part.UsedBy != "" {
				text += ": " + part.UsedBy
			}
			text += "]"
		}
		properties = append(properties, Property{"clavesight:pq-readiness-part", text})
	}
	for _, image := range r.Images {
		properties = append(properties, Property{"clavesight:pq-readiness-image", image.Name + ": TLS " + image.TLS + ", SSH " + image.SSH})
	}
	return properties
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
// whether the machine lets it (that is the readiness summary's job).
func (b *builder) addProvides(report *hostscan.Report) {
	tlsGroups := func() []string {
		refs := []string{}
		for _, name := range providedTLSGroups {
			canonical, primitives, _ := tlsscan.GroupByName(name)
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
				refs = append(refs, b.addAlgorithm(algorithm{name: name, role: roleKeyExchange, primitives: sshscan.KeyExchangePrimitives(name)}))
			}
			b.provides(libraryComponent(library).BOMRef, refs...)
		}
	}
	for _, j := range report.Java {
		if slices.Contains(j.Capabilities, java.CapabilityTLSMLKEM) {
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
func (b *builder) addDiskEncryption(d *hostscan.DiskEncryption) {
	for _, v := range d.Volumes {
		refs := []string{}
		if v.Algorithm != "" {
			refs = append(refs, b.addAlgorithm(algorithm{name: v.Algorithm, role: roleEncryption, primitives: v.Primitives,
				classification: v.Classification, reason: v.Reason}))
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
func (b *builder) addVPN(v *hostscan.VPNSettings) {
	for _, c := range v.IPsec {
		classical, mlkem := []ikescan.AlgorithmReport{}, []ikescan.AlgorithmReport{}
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
		properties = append(properties, Property{"clavesight:pq-readiness", hostscan.AnswerWord(c.PostQuantum) + " (" + c.Why + ")"})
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
			refs = append(refs, b.addAlgorithm(algorithm{name: a.Name, role: roleKeyExchange, primitives: a.Primitives,
				classification: a.Classification, reason: a.Reason}))
		}
		properties := []Property{{"clavesight:source", t.File + " (" + t.Source + ")"},
			{"clavesight:wireguard-peers", strconv.Itoa(t.Peers)},
			{"clavesight:wireguard-peers-with-preshared-key", strconv.Itoa(t.PeersWithPresharedKey)}}
		if t.PostQuantum != "" {
			properties = append(properties, Property{"clavesight:pq-readiness", hostscan.AnswerWord(t.PostQuantum) + " (" + t.Why + ")"})
		}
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
func (b *builder) addSSHServers(servers []hostscan.SSHServer) {
	for _, server := range servers {
		refs := []string{}
		for _, kex := range server.KeyExchange {
			refs = append(refs, b.addAlgorithm(algorithm{name: kex.Name, role: roleKeyExchange, primitives: kex.Primitives,
				classification: kex.Classification, reason: kex.Reason}))
		}
		for _, key := range server.HostKeyAlgorithms {
			refs = append(refs, b.addAlgorithm(algorithm{name: key.Name, role: roleSignature, primitives: key.Primitives,
				classification: key.Classification, reason: key.Reason}))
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
			refs = append(refs, b.addAlgorithm(algorithm{name: name, role: roleSignature, primitives: key.Algorithm.Primitives,
				classification: key.Algorithm.Classification, reason: key.Algorithm.Reason}))
		}
		refs = append(refs, b.addAuthorityKeys(server.UserCAKeys)...)
		for _, cert := range server.HostCertificates {
			if cert.Note != "" {
				continue
			}
			refs = append(refs,
				b.addAlgorithm(algorithm{name: keyAlgorithmName(cert.KeyKind, cert.Bits, cert.Curve), role: roleSignature,
					primitives: cert.Key.Primitives, classification: cert.Key.Classification, reason: cert.Key.Reason}),
				b.addAlgorithm(algorithm{name: keyAlgorithmName(cert.AuthorityKind, cert.AuthorityBits, cert.AuthorityCurve), role: roleSignature,
					primitives: cert.Authority.Primitives, classification: cert.Authority.Classification, reason: cert.Authority.Reason}))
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
			Properties: []Property{{"clavesight:source", strings.Join(server.Files, ", ")}},
		})
	}
}

// addSSHClients adds, for each OpenSSH client, a protocol component pointing
// at the key exchanges its own ssh_config allows. (Names that come from the
// crypto policy are added with the policy.)
func (b *builder) addSSHClients(clients []hostscan.SSHClient) {
	for _, client := range clients {
		refs := []string{}
		for _, kex := range client.KeyExchange {
			refs = append(refs, b.addAlgorithm(algorithm{name: kex.Name, role: roleKeyExchange, primitives: kex.Primitives,
				classification: kex.Classification, reason: kex.Reason}))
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
func (b *builder) addHostSSHSymmetric(ciphers, macs []hostscan.Algorithm) []string {
	refs := []string{}
	for _, list := range []struct {
		kind, role string
		algorithms []hostscan.Algorithm
	}{
		{"encryption", roleEncryption, ciphers},
		{"mac", roleMAC, macs},
	} {
		for _, a := range list.algorithms {
			refs = append(refs, b.addAlgorithm(algorithm{
				ref:  "algorithm:ssh-" + list.kind + ":" + a.Name,
				name: a.Name, role: list.role, primitives: a.Primitives,
				classification: a.Classification, reason: a.Reason,
			}))
		}
	}
	return refs
}

// addAuthorityKeys adds the certificate authority keys a server or client
// trusts as signature algorithm components, and gives their references.
func (b *builder) addAuthorityKeys(keys []hostscan.SSHAuthorityKey) []string {
	refs := []string{}
	for _, key := range keys {
		if key.Note != "" {
			continue
		}
		refs = append(refs, b.addAlgorithm(algorithm{name: keyAlgorithmName(key.Kind, key.Bits, key.Curve), role: roleSignature,
			primitives: key.Algorithm.Primitives, classification: key.Algorithm.Classification, reason: key.Algorithm.Reason}))
	}
	return refs
}

// inContainer is ", in <container>" for a certificate in a running container.
func inContainer(c hostscan.MachineCertificate) string {
	if c.Container == "" {
		return ""
	}
	return ", in " + c.Container
}
