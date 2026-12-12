package cbom

// This file builds an environment-wide CBOM: one CycloneDX document for
// every server and client in a results file (see the results package),
// made with "clavesight -from results.jsonl -cbom".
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
//     findings, notes, policy and scan time, which are in the document's
//     metadata in a one-server CBOM, become properties of that component,
//     with the machine and site it was scanned from.
//   - Protocol components belong to one server, so each gets the server's
//     name in its bom-ref ("protocol:<host>:<port>:TLS 1.3") and its name.
//   - Algorithms, certificates and keys are shared: an algorithm used by
//     200 servers, or a certificate used on several hosts, appears once.
//     (If two reports were classified by different policies, the first
//     one's classification of a shared algorithm is kept.)
//   - The "dependencies" section links each server or client to its
//     protocol components, which in turn point at the algorithms and
//     certificates they use.
//   - Servers and clients are linked to the host they run on, when a host
//     scan shows which that is (linkhosts.go).

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/clavesight/clavesight/host/hostscan"
	"github.com/clavesight/clavesight/protocols/tlsscan"
	"github.com/clavesight/clavesight/results"
	"github.com/clavesight/clavesight/scanner"
	"github.com/clavesight/clavesight/wording"
)

// BuildEnvironment makes one CBOM from the newest result for each server
// client and host (see results.Latest). failed lists targets whose latest scan
// failed, and source names the results file, for the metadata.
func BuildEnvironment(servers, clients, hosts []results.Record, failed []string, source string) *BOM {
	subject := &Component{
		Type:        "application",
		BOMRef:      "environment",
		Name:        "environment",
		Description: wording.Count(len(servers), "server") + ", " + wording.Count(len(clients), "client") + " and " + wording.Count(len(hosts), "host") + " scanned by clavesight",
		Properties:  []Property{{"clavesight:results-file", source}},
	}
	b := newBuilder(time.Now(), subject)

	for _, record := range servers {
		b.addPart(Build(record.Server), "server:"+results.ServerKey(record), results.ServerLabel(record), record)
	}
	for _, record := range clients {
		b.addPart(BuildClient(record.Client), "client:"+results.ClientKey(record), results.ClientLabel(record), record)
	}
	for _, record := range hosts {
		b.addPart(BuildHost(record.Host), "host:"+results.HostKey(record), results.HostLabel(record), record)
	}
	b.linkHosts(servers, clients, hosts)
	b.linkRoots(servers, hosts)
	b.bom.Metadata.Properties = append(b.bom.Metadata.Properties, readinessTotals(hosts)...)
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
	// (findings, notes, policy) moved onto it.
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
	// A host also depends on its libraries and packages, which are shared
	// between hosts that have the same one (a library file's facts are
	// the same on every machine). Java installations are made the host's
	// own, like protocols, because their settings can differ between
	// machines with the same Java.
	protocols := []string{}
	for _, component := range part.Components {
		if strings.HasPrefix(component.BOMRef, "library:") || strings.HasPrefix(component.BOMRef, "package:") ||
			strings.HasPrefix(component.BOMRef, "go:") || strings.HasPrefix(component.BOMRef, "jar:") {
			protocols = append(protocols, component.BOMRef)
		}
		// A host also depends on the roots its trust stores hold (those
		// the host CBOM lists). (A server's certificates are reached
		// through its protocols instead.)
		if strings.HasPrefix(ref, "host:") && strings.HasPrefix(component.BOMRef, "certificate:") {
			protocols = append(protocols, component.BOMRef)
		}
		if strings.HasPrefix(component.BOMRef, "java:") {
			component.BOMRef = "java:" + strings.TrimPrefix(ref, "host:") + ":" + strings.TrimPrefix(component.BOMRef, "java:")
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
		if strings.HasPrefix(from, "java:") {
			from = "java:" + strings.TrimPrefix(ref, "host:") + ":" + strings.TrimPrefix(from, "java:")
		}
		if len(dependency.DependsOn) > 0 {
			b.dependsOn(from, dependency.DependsOn...)
		}
		if len(dependency.Provides) > 0 {
			b.provides(from, dependency.Provides...)
		}
	}
}

// hostRoot is a root found by host scans, and the hosts that trust it.
type hostRoot struct {
	root  hostscan.TrustedRoot
	hosts []string // host bom-refs
}

// linkRoots connects the servers' certificate chains with the roots the
// host scans found:
//
//   - A chain whose top certificate's issuer is not known (the scanning
//     machine did not trust it, as with a private CA) is matched with a
//     host's root by name: the certificate's issuer must be the root's
//     subject, and, when both have them, its authority key identifier the
//     root's subject key identifier. The signature cannot be checked (the
//     results file does not keep whole certificates), and the
//     clavesight:issued-by property says so.
//   - Each host is linked to every root a server's chain leads to that it
//     trusts: "this chain leads to this root; these machines trust it".
//     Trust belongs to the client: this says nothing about whether the
//     host connects to the server.
func (b *builder) linkRoots(servers, hosts []results.Record) {
	roots := map[string]*hostRoot{} // by SHA-256 fingerprint
	bySubject := map[string][]string{}
	for _, record := range hosts {
		hostRef := "host:" + results.HostKey(record)
		for _, store := range record.Host.TrustStores {
			for _, root := range store.Roots {
				found := roots[root.SHA256Fingerprint]
				if found == nil {
					found = &hostRoot{root: root}
					roots[root.SHA256Fingerprint] = found
					bySubject[root.Subject] = append(bySubject[root.Subject], root.SHA256Fingerprint)
				}
				if !slices.Contains(found.hosts, hostRef) {
					found.hosts = append(found.hosts, hostRef)
				}
			}
		}
	}
	if len(roots) == 0 {
		return
	}

	reached := []string{} // root fingerprints the servers' chains lead to, in order
	reach := func(fingerprint string) {
		if roots[fingerprint] != nil && !slices.Contains(reached, fingerprint) {
			reached = append(reached, fingerprint)
		}
	}
	for _, record := range servers {
		for _, certificate := range serverCertificates(record.Server) {
			links := []chainLink{{certificate.Subject, certificate.Issuer, certificate.SHA256Fingerprint,
				certificate.IssuerFingerprint, certificate.AuthorityKeyID}}
			for _, link := range certificate.Chain {
				links = append(links, chainLink{link.Subject, link.Issuer, link.SHA256Fingerprint, link.IssuerFingerprint, link.AuthorityKeyID})
			}
			for _, link := range links {
				reach(link.fingerprint) // a root sent, or added from the scanning machine's store
				if link.subject == link.issuer || link.issuerFingerprint != "" {
					continue // self-signed, or its issuer is known
				}
				for _, fingerprint := range bySubject[link.issuer] {
					match, ok := keyIDMatch(link.authorityKeyID, roots[fingerprint].root.SubjectKeyID)
					if !ok {
						continue
					}
					rootRef := b.addX509(rootCertificate(roots[fingerprint].root))
					ref := "certificate:" + link.fingerprint
					b.dependsOn(ref, rootRef)
					b.addProperty(ref, Property{"clavesight:issued-by", rootRef + " (" + match + "; a root found by a host scan)"})
					reach(fingerprint)
				}
			}
		}
	}

	for _, fingerprint := range reached {
		ref := b.addX509(rootCertificate(roots[fingerprint].root))
		for _, hostRef := range roots[fingerprint].hosts {
			b.dependsOn(hostRef, ref)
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
// both SQL Server modes, and the servers HTTPS redirects led to.
func serverCertificates(report *scanner.Report) []tlsscan.CertificateReport {
	if report == nil {
		return nil
	}
	list := []tlsscan.CertificateReport{}
	for _, tls := range []*tlsscan.Report{report.TLS, report.TLSStrict} {
		if tls != nil {
			list = append(list, tls.Certificates...)
		}
	}
	return append(list, serverCertificates(report.RedirectScan)...)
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

// readinessTotals counts the hosts by their post-quantum readiness
// answer, for TLS and for SSH: "TLS: 3 ready, 5 partly, 2 not ready" is the first
// thing someone looking at a whole estate wants. Hosts saved before the
// summary existed are counted as "not summarised".
func readinessTotals(hosts []results.Record) []Property {
	if len(hosts) == 0 {
		return nil
	}
	order := []string{hostscan.ReadyYes, hostscan.ReadyPartly, hostscan.ReadyNo, hostscan.ReadyUnknown, hostscan.ReadyNone, "not summarised"}
	count := func(answer func(*hostscan.PQReadiness) string) string {
		counts := map[string]int{}
		for _, record := range hosts {
			if record.Host.PQReadiness == nil {
				counts["not summarised"]++
			} else {
				counts[answer(record.Host.PQReadiness)]++
			}
		}
		parts := []string{}
		for _, answer := range order {
			if counts[answer] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", counts[answer], hostscan.AnswerWord(answer)))
			}
		}
		return wording.Count(len(hosts), "host") + ": " + strings.Join(parts, ", ")
	}
	return []Property{
		{"clavesight:pq-readiness-tls-hosts", count(func(r *hostscan.PQReadiness) string { return r.TLS })},
		{"clavesight:pq-readiness-ssh-hosts", count(func(r *hostscan.PQReadiness) string { return r.SSH })},
	}
}
