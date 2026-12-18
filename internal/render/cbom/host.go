package cbom

// This file builds a CBOM from a host report ("clavesight host -report cbom"): a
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
//   - A service whose TLS settings were read is a component of type
//     "application", bom-ref "service-settings:<name>", with each setting as a
//     property. With -probe-services, what each listening service accepted
//     is protocol components, "protocol:service:<port>:TLS 1.3", as a network
//     scan's.

import (
	"fmt"
	"github.com/clavesight/clavesight/internal/subject"

	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/judge/certinfo"
)

// BuildHost makes a CycloneDX CBOM from one host report.
func BuildHost(subjects subject.Set, report *hostreport.Report) *BOM {
	b := newBuilder(subjects, report.ScanStarted, hostComponent(subjects, report))
	for _, f := range subjects.Finders { // the finders: Go programs
		f.AddToCBOM(report, b)
	}
	for _, s := range subjects.Hosts { // the subjects: disk encryption, VPN settings
		if s.Present(report) {
			s.AddToCBOM(report, b)
		}
	}
	b.addProvides(report)
	b.addNotes(report.Notes, report.Problems)
	return b.bom
}

// hostComponent describes the scanned machine.
func hostComponent(subjects subject.Set, report *hostreport.Report) *Component {
	m := report.Machine
	properties := []Property{
		{"clavesight:role", "host"},
		{"clavesight:os", m.OS},
		{"clavesight:architecture", m.Architecture},
		{"clavesight:administrator", m.Administrator.YesNo()},
		{"clavesight:fips-mode", report.FIPSMode.OnOff()},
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
	if report.TPM != nil {
		properties = append(properties, Property{"clavesight:tpm", report.TPM.String()})
	}
	for _, s := range subjects.Hosts { // the subjects' properties of the machine
		if described, ok := s.(subject.Described); ok && s.Present(report) {
			for _, property := range described.MachineProperties(report) {
				properties = append(properties, Property{property.Name, property.Value})
			}
		}
	}
	for _, finder := range subjects.Finders { // the finders' properties of the machine (the OpenSSL configurations)
		if described, ok := finder.(subject.Described); ok {
			for _, property := range described.MachineProperties(report) {
				properties = append(properties, Property{property.Name, property.Value})
			}
		}
	}
	if d := report.DiskSearch; d != nil {
		properties = append(properties, Property{"clavesight:disk-search", fmt.Sprintf(
			"searched %s; %d folders, %d files in %.1f seconds; %d folders and %d archives not readable",
			strings.Join(d.Started, ", "), d.Folders, d.Files, d.Seconds, d.FoldersNotRead, d.ArchivesNotRead)})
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

// baseName gives the last part of a path, from Windows (C:\x\y.exe) or
// anywhere else (/usr/bin/y): a results file made on one system may be
// turned into a CBOM on another, so filepath.Base is not enough.
func baseName(path string) string {
	return path[strings.LastIndexAny(path, `/\`)+1:]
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

// tlsGroups adds the components of the post-quantum TLS groups a library or
// program can provide, and gives their references.
func (b *builder) tlsGroups() []string {
	refs := []string{}
	for _, name := range providedTLSGroups {
		canonical, primitives, _ := tlsreport.GroupByName(name)
		refs = append(refs, b.addAlgorithm(algorithm{name: canonical, role: roleKeyExchange, primitives: primitives}))
	}
	return refs
}

// addProvides links each library, Java and Go program that implements a
// post-quantum key exchange to that algorithm's component, with the
// standard CycloneDX "provides". It says what the component can do, not
// whether the machine lets it (that is the readiness report's job).
func (b *builder) addProvides(report *hostreport.Report) {
	for _, f := range b.subjects.Finders { // the finders: Go programs
		if p, ok := f.(subject.Providing); ok {
			p.Provides(report, b)
		}
	}
}
