package cbom

// This file builds an environment-wide CBOM: one CycloneDX document for
// every server and client in a results file (see the results package),
// made with "clavesight report results.jsonl --format cbom".
//
// It is made by building the usual one-server CBOM for each newest report
// (Build, BuildClient or BuildHost) and putting them together:
//
//   - Each server or client becomes a component of type "application",
//     with bom-ref "server:<key>" or "client:<key>" (see results.ServerKey
//     and results.ClientKey: host and port, plus the site and, for local
//     targets such as localhost and for clients, the machine). Each
//     machine scanned with "clavesight host" becomes a component of type
//     "operating-system", with bom-ref "host:<key>" (results.HostKey). Its name
//     says the same for people ("localhost:443 on server1"). Its
//     notes and scan time, which are in the document's
//     metadata in a one-server CBOM, become properties of that component,
//     with the machine and site it was scanned from.
//   - Protocol components belong to one server, so each gets the server's
//     name in its bom-ref ("protocol:<host>:<port>:TLS 1.3") and its name.
//   - Algorithms, certificates and keys are shared: an algorithm used by
//     200 servers, or a certificate used on several hosts, appears once.
//   - The "dependencies" section links each server or client to its
//     protocol components, which in turn point at the algorithms and
//     certificates they use.
//   - Servers and clients are linked to the host they run on, when a host
//     scan shows which that is (linkhosts.go).

import (
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// BuildEnvironment makes one CBOM from the newest result for each server
// client and host (see results.Latest). failed lists targets whose latest scan
// failed, and source names the results file, for the metadata.
func BuildEnvironment(subjects subject.Set, servers, clients, hosts []results.Record, failed []string, source string) *BOM {
	subject := &Component{
		Type:        "application",
		BOMRef:      "environment",
		Name:        "environment",
		Description: wording.Count(len(servers), "server") + ", " + wording.Count(len(clients), "client") + " and " + wording.Count(len(hosts), "host") + " scanned by Clavesight",
		Properties:  []Property{{"clavesight:results-file", source}},
	}
	b := newBuilder(subjects, time.Now(), subject)

	for _, record := range servers {
		b.addPart(Build(subjects, record.Server), "server:"+results.ServerKey(record), results.ServerLabel(record), record)
	}
	for _, record := range clients {
		b.addPart(BuildClient(subjects, record.Client), "client:"+results.ClientKey(record), results.ClientLabel(record), record)
	}
	for _, record := range hosts {
		b.addPart(BuildHost(subjects, record.Host), "host:"+results.HostKey(record), results.HostLabel(record), record)
	}
	b.linkHosts(servers, clients, hosts)
	b.linkRoots(servers, hosts)
	for _, failure := range failed {
		b.bom.Metadata.Properties = append(b.bom.Metadata.Properties, Property{"clavesight:failed-target", failure})
	}
	return b.bom
}

// addPart adds one server's (or client's) CBOM to the environment CBOM.
// ref is the bom-ref to give the server, and label its name, which is also
// added to the names of its protocol components.
func (b *builder) addPart(part *BOM, ref string, label string, record results.Record) {
	// The server itself, with the one-server CBOM's metadata properties
	// (notes and problems) moved onto it.
	subject := *part.Metadata.Component
	subject.BOMRef = ref
	subject.Name = label
	subject.Properties = append(append([]Property{}, subject.Properties...), part.Metadata.Properties...)
	subject.Properties = append(subject.Properties, Property{"clavesight:saved-at", record.SavedAt.Format(time.RFC3339)})
	if record.ScannedFrom != "" {
		subject.Properties = append(subject.Properties, Property{"clavesight:scanned-from", record.ScannedFrom})
	}
	if record.MachineID != "" && !hasProperty(subject.Properties, "clavesight:machine-id") { // a host's own CBOM has it already
		subject.Properties = append(subject.Properties, Property{"clavesight:machine-id", record.MachineID + " (from " + record.MachineIDSource + ")"})
	}
	if record.Site != "" {
		subject.Properties = append(subject.Properties, Property{"clavesight:site", record.Site})
	}
	b.add(subject)

	// Its cryptography. Protocol components are made its own; the rest
	// are shared with other servers (add skips a bom-ref already there).
	// A host also depends on its libraries and packages (subject.Referring
	// says which kinds), which are shared between hosts that have the same one (a library file's facts are
	// the same on every machine). Java installations are made the host's
	// own, like protocols, because their settings can differ between
	// machines with the same Java.
	protocols := []string{}
	refs := machineRefs(b.subjects)
	for _, component := range part.Components {
		kind, depends := refKind(refs, component.BOMRef)
		if depends && !kind.PerMachine {
			protocols = append(protocols, component.BOMRef)
		}
		// A host also depends on the roots its trust stores hold (those
		// the host CBOM lists). (A server's certificates are reached
		// through its protocols instead.)
		if strings.HasPrefix(ref, "host:") && strings.HasPrefix(component.BOMRef, "certificate:") {
			protocols = append(protocols, component.BOMRef)
		}
		if depends && kind.PerMachine {
			component.BOMRef = ownRef(kind, ref, component.BOMRef)
			component.Name = component.Name + " (" + label + ")"
			protocols = append(protocols, component.BOMRef)
		}
		if strings.HasPrefix(component.BOMRef, "protocol:") {
			component.BOMRef = "protocol:" + strings.TrimPrefix(ref, "server:") + ":" + strings.TrimPrefix(component.BOMRef, "protocol:")
			// (A client's ref keeps its "client:" start, so it cannot clash with a server's.)
			component.Name = component.Name + " (" + label + ")"
			protocols = append(protocols, component.BOMRef)
		}
		b.add(component)
	}
	if len(protocols) > 0 { // an unreadable client, or a host with nothing found, has none
		b.dependsOn(ref, protocols...)
	}
	// Its certificates' links to their issuers, and what its libraries,
	// Java and Go programs provide (Java refs made the host's own, as
	// above).
	for _, dependency := range part.Dependencies {
		from := dependency.Ref
		if kind, found := refKind(refs, from); found && kind.PerMachine {
			from = ownRef(kind, ref, from)
		}
		if len(dependency.DependsOn) > 0 {
			b.dependsOn(from, dependency.DependsOn...)
		}
		if len(dependency.Provides) > 0 {
			b.provides(from, dependency.Provides...)
		}
	}
}

// machineRefs gathers the kinds of component a machine depends on, from the
// finders and host subjects.
func machineRefs(subjects subject.Set) []subject.MachineRef {
	refs := []subject.MachineRef{}
	for _, finder := range subjects.Finders {
		if referring, ok := finder.(subject.Referring); ok {
			refs = append(refs, referring.MachineRefs()...)
		}
	}
	for _, host := range subjects.Hosts {
		if referring, ok := host.(subject.Referring); ok {
			refs = append(refs, referring.MachineRefs()...)
		}
	}
	return refs
}

// refKind says which of those kinds a component's reference is, if any.
func refKind(refs []subject.MachineRef, ref string) (subject.MachineRef, bool) {
	for _, kind := range refs {
		if strings.HasPrefix(ref, kind.Prefix) {
			return kind, true
		}
	}
	return subject.MachineRef{}, false
}

// ownRef makes a reference one machine's own: "java:/opt/jdk@21" on the
// host "host:web1" is "java:web1:/opt/jdk@21".
func ownRef(kind subject.MachineRef, host, ref string) string {
	return kind.Prefix + strings.TrimPrefix(host, "host:") + ":" + strings.TrimPrefix(ref, kind.Prefix)
}

// linkRoots connects the servers' certificate chains with the roots the
// host scans found:
//
//   - A chain whose top certificate's issuer is not known (the scanning
//     machine did not trust it, as with a private CA) is matched with a
//     host's root by name: the certificate's issuer must be the root's
//     subject, and, when both have them, its authority key identifier the
//     root's subject key identifier. The signature is not checked (older
//     results files do not keep whole certificates), and the
//     clavesight:issued-by property says so.
//
// Each host already depends on every root it trusts (its host CBOM lists
// them all; see addTrustStores and addPart), so a reader can go from a
// server's chain to its root and on to the machines that trust it. Trust
// belongs to the client: that says nothing about whether the machine
// connects to the server.
func (b *builder) linkRoots(servers, hosts []results.Record) {
	roots := map[string]hostreport.TrustedRoot{} // by SHA-256 fingerprint
	bySubject := map[string][]string{}
	for _, record := range hosts {
		for _, host := range b.subjects.Hosts {
			rooting, ok := host.(subject.Rooting)
			if !ok {
				continue
			}
			for _, root := range rooting.TrustedRoots(record.Host) {
				if _, found := roots[root.SHA256Fingerprint]; !found {
					roots[root.SHA256Fingerprint] = root
					bySubject[root.Subject] = append(bySubject[root.Subject], root.SHA256Fingerprint)
				}
			}
		}
	}
	if len(roots) == 0 {
		return
	}

	for _, record := range servers {
		for _, certificate := range serverCertificates(b.subjects, record.Server) {
			links := []chainLink{{certificate.Subject, certificate.Issuer, certificate.SHA256Fingerprint,
				certificate.IssuerFingerprint, certificate.AuthorityKeyID}}
			for _, link := range certificate.Chain {
				links = append(links, chainLink{link.Subject, link.Issuer, link.SHA256Fingerprint, link.IssuerFingerprint, link.AuthorityKeyID})
			}
			for _, link := range links {
				if link.subject == link.issuer || link.issuerFingerprint != "" {
					continue // self-signed, or its issuer is known
				}
				for _, fingerprint := range bySubject[link.issuer] {
					match, ok := keyIDMatch(link.authorityKeyID, roots[fingerprint].SubjectKeyID)
					if !ok {
						continue
					}
					rootRef := b.AddCertificate(subject.RootCertificate(roots[fingerprint]))
					ref := "certificate:" + link.fingerprint
					b.dependsOn(ref, rootRef)
					b.addProperty(ref, Property{"clavesight:issued-by", rootRef + " (" + match + "; a root found by a host scan)"})
				}
			}
		}
	}
}

// chainLink is what linkRoots needs of one certificate in a chain.
type chainLink struct {
	subject, issuer, fingerprint, issuerFingerprint, authorityKeyID string
}

// keyIDMatch says whether a certificate's authority key identifier fits a
// root's subject key identifier (when either is missing, the name alone
// has to do), and how the match was made.
func keyIDMatch(authorityKeyID, subjectKeyID string) (string, bool) {
	if authorityKeyID == "" || subjectKeyID == "" {
		return "issuer name only (signature not checked)", true
	}
	if authorityKeyID != subjectKeyID {
		return "", false
	}
	return "issuer name and key identifier (signature not checked)", true
}

// serverCertificates lists every certificate report in a server report:
// those the subjects hold (both SQL Server modes), the QUIC service an HTTPS server advertised, and
// the servers HTTPS redirects led to.
func serverCertificates(subjects subject.Set, report *netreport.Server) []tlsreport.CertificateReport {
	if report == nil {
		return nil
	}
	found := []tlsreport.CertificateReport{}
	for _, s := range subjects.Servers {
		if c, ok := s.(subject.Certificated); ok && s.Present(report) {
			found = append(found, c.Certificates(report)...)
		}
	}
	found = append(found, serverCertificates(subjects, report.QUICScan)...)
	return append(found, serverCertificates(subjects, report.RedirectScan)...)
}

// addProperty adds a property to a component already in the BOM, unless
// it has that property with that value already.
func (b *builder) addProperty(ref string, property Property) {
	i, found := b.index[ref]
	if !found {
		return
	}
	for _, existing := range b.bom.Components[i].Properties {
		if existing == property {
			return
		}
	}
	b.bom.Components[i].Properties = append(b.bom.Components[i].Properties, property)
}
