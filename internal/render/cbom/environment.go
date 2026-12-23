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
//   - What was found on machines is shared too, if it is the same on each, or
//     else is each machine's own (see addPart).
//   - The "dependencies" section links each server or client to its
//     protocol components, which in turn point at the algorithms and
//     certificates they use.
//   - Servers and clients are linked to the host they run on, when a host
//     scan shows which that is (linkhosts.go).

import (
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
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

// addPart adds one server's (or client's, or machine's) CBOM to the environment
// CBOM. ref is the bom-ref to give the server, and label its name, which is also
// added to the names of the components that are its own.
//
// What a component's reference starts with decides whose it is:
//
//   - Protocols are always the server's or machine's own.
//   - Algorithms, certificates and keys are shared by everything that uses
//     them. (A key's or certificate's reference is its fingerprint.)
//   - Of the rest, all found on machines, subject.Referring says which kinds
//     are each machine's own: a Java installation's settings, or what is in a
//     private key file, can differ under the same path. Others, such as a
//     library, are shared between machines that have the same one, but only if
//     it really is the same (see sameThing).
func (b *builder) addPart(part *BOM, ref string, label string, record results.Record) {
	isHost := strings.HasPrefix(ref, "host:")
	refs := machineRefs(b.subjects)
	own := map[string]string{} // reference in part -> reference here, where they differ
	parts := []Component{}
	uses := []string{} // what the server or machine depends on
	for _, component := range part.Components {
		partRef := component.BOMRef
		kind, depends := refKind(refs, partRef)
		switch {
		case strings.HasPrefix(partRef, "protocol:"):
			// (A client's ref keeps its "client:" start, so it cannot clash with a server's.)
			own[partRef] = "protocol:" + strings.TrimPrefix(ref, "server:") + ":" + strings.TrimPrefix(partRef, "protocol:")
			uses = append(uses, own[partRef])
		case depends:
			if kind.PerMachine || !b.sameThing(component) {
				own[partRef] = ownRef(kind, ref, partRef)
				uses = append(uses, own[partRef])
			} else {
				uses = append(uses, partRef)
				component.Properties = labelLinkedBy(component.Properties, label)
			}
		case isHost && strings.HasPrefix(partRef, "certificate:"):
			// A host depends on the roots its trust stores hold. (A server's
			// certificates are reached through its protocols instead.)
			uses = append(uses, partRef)
		}
		if renamed, found := own[partRef]; found {
			component.BOMRef = renamed
			component.Name += " (" + label + ")"
		}
		parts = append(parts, component)
	}

	// The server itself, with the one-server CBOM's metadata properties
	// (notes and problems) moved onto it.
	subject := *part.Metadata.Component
	subject.BOMRef = ref
	subject.Name = label
	subject.Properties = append(append([]Property{}, subject.Properties...), part.Metadata.Properties...)
	for i := range subject.Properties {
		subject.Properties[i].Value = renameFirst(subject.Properties[i].Value, own)
	}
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

	for _, component := range parts {
		b.addShared(component)
	}
	if len(uses) > 0 { // an unreadable client, or a host with nothing found, has none
		b.dependsOn(ref, uses...)
	}

	// Its certificates' links to their issuers, and what its libraries,
	// Java and Go programs provide. These point only at things that are shared.
	for _, dependency := range part.Dependencies {
		from := dependency.Ref
		if renamed, found := own[from]; found {
			from = renamed
		}
		if len(dependency.DependsOn) > 0 {
			b.dependsOn(from, dependency.DependsOn...)
		}
		if len(dependency.Provides) > 0 {
			b.provides(from, dependency.Provides...)
		}
	}
}

// linkedBy is the property that says what needs a library. It is about the
// machine, not the library, so in an environment CBOM a shared library has one
// for each machine, which starts with the machine's name.
const linkedBy = "clavesight:linked-by"

// labelLinkedBy puts a machine's name in front of what needs a library there.
func labelLinkedBy(properties []Property, label string) []Property {
	labelled := slices.Clone(properties)
	for i := range labelled {
		if labelled[i].Name == linkedBy {
			labelled[i].Value = label + ": " + labelled[i].Value
		}
	}
	return labelled
}

// aboutTheMachine are the properties of a component that are about the machine
// it was found on, and do not make it another thing.
var aboutTheMachine = map[string]bool{linkedBy: true, "clavesight:found-by": true, "clavesight:other-path": true}

// sameThing says whether a machine's component can share the one already there
// with its reference (or there is none yet). A path and a version do not say
// everything: a distribution or an administrator can build the same version of
// a library without ML-KEM, and the two must not be given each other's
// abilities.
func (b *builder) sameThing(component Component) bool {
	position, found := b.index[component.BOMRef]
	if !found {
		return true
	}
	thing := func(c Component) Component {
		c.Properties = slices.DeleteFunc(slices.Clone(c.Properties), func(p Property) bool { return aboutTheMachine[p.Name] })
		return c
	}
	return reflect.DeepEqual(thing(b.bom.Components[position]), thing(component))
}

// addShared adds a component. If one with its reference is there already, that
// is the same thing seen elsewhere, and it is given what only this scan knows:
// a certificate's details or issuer, or what needs a library on this machine.
func (b *builder) addShared(component Component) {
	position, found := b.index[component.BOMRef]
	if !found {
		b.add(component)
		return
	}
	if certificate := component.CryptoProperties; certificate != nil && certificate.CertificateProperties != nil {
		fillInCertificate(b.bom.Components[position].CryptoProperties.CertificateProperties, certificate.CertificateProperties)
	}
	for _, property := range component.Properties {
		// Which certificates a server sent is about that server alone.
		if property.Name != certificateSource {
			b.addProperty(component.BOMRef, property)
		}
	}
}

// fillInCertificate gives a certificate the details another scan has of it, if
// it has none.
func fillInCertificate(into, from *CertificateProperties) {
	if into.Fingerprint == nil {
		into.Fingerprint, into.CertificateExtensions = from.Fingerprint, from.CertificateExtensions
	}
	if into.SerialNumber == "" {
		into.SerialNumber = from.SerialNumber
	}
}

// renameFirst changes the reference that a machine's property starts with
// ("private-key:/etc/ssl/key.pem in ..."), if that component was given one of
// the machine's own. A path can hold spaces, so the longest that fits is taken.
func renameFirst(value string, own map[string]string) string {
	longest := ""
	for ref := range own {
		rest, found := strings.CutPrefix(value, ref)
		if found && len(ref) > len(longest) && (rest == "" || rest[0] == ' ' || rest[0] == ':') {
			longest = ref
		}
	}
	if longest == "" {
		return value
	}
	return own[longest] + value[len(longest):]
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
	roots := map[string]trustreport.Root{} // by SHA-256 fingerprint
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
					b.addProperty(ref, Property{issuedBy, rootRef + " (" + match + "; a root found by a host scan)"})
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
