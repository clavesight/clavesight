// Package machinecerts is the subject for the machine's own certificates:
// the ones its services present.
package machinecerts

// The machine's own certificates as a subject (see package subject):
// reading is in collect.go; this file judges them, draws the MACHINE
// CERTIFICATES section, gives their readiness parts and adds the CBOM
// components. Their answer is its own ("Certificate", shown as
// Certificates), not part of TLS or SSH, and for information only.

import (
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/truststore"
)

// Name is the subject's name.
const Name = "machine-certificates"

// Subject is the machine's own certificates.
type Subject struct{}

var (
	_ subject.Host         = Subject{}
	_ subject.Needing      = Subject{}
	_ subject.Placed       = Subject{}
	_ subject.AfterRunning = Subject{}
	_ subject.Pathed       = Subject{}
	_ subject.Showing      = Subject{}
	_ subject.Answering    = Subject{}
)

// The optional parts of a host subject it takes part in: placed where the
// section always was (after the trust stores), and told what
// was running.
func (Subject) Place() subject.Place { return subject.PlaceAfterConfigs }

// Name is the subject's name.
func (Subject) Name() string { return Name }

// Needs (subject.Needing): a certificate's issuer is looked for among the
// roots that the trust stores' subject read.
func (Subject) Needs() []string { return []string{truststore.Name} }

// Paths are the files and folders the findings are at (see
// subject.Pathed).
func (Subject) Paths(report *hostreport.Report) []string {
	paths := []string{}
	for _, c := range report.Certificates {
		paths = append(paths, c.Store)
	}
	return paths
}

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Subject) Shown() subject.Shown {
	return subject.Shown{Starts: []string{"Machine certificate "}}
}

// Present says whether the machine holds any certificates of its own.
func (Subject) Present(report *hostreport.Report) bool { return len(report.Certificates) > 0 }

// ReadinessAnswer describes the answer the parts below make up.
func (Subject) ReadinessAnswer() subject.MachineAnswer {
	return subject.MachineAnswer{Protocol: hostreport.AnswerCertificate, Label: "Certificates", Information: true}
}

// Judge classifies the key and signature of each of the machine's own
// certificates that has not expired, and of the issuers above it, as the
// network scan does for a server's chain: the certificate itself as an
// end-entity, the others by their role. A self-signed certificate's
// signature is not classified. A root's key is already a finding under its
// trust store, so only the other issuers get findings of their own; every
// link gets a verdict.
func (Subject) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for i := range report.Certificates {
		certificate := &report.Certificates[i]
		if certificate.Expired {
			continue
		}
		where := "certificate " + certinfo.FriendlyNames(certificate.Subject) + " (" + certificate.Store + ")"

		key := &certificate.PublicKey
		verdict := c.ClassifyAs(subject.ProtocolTLS, subject.UseEndEntity, key.Text()+" in "+where,
			certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve))
		f.Judge(certreport.PartMachineKey, certificate.SHA256Fingerprint, verdict)
		f.NoteItem("Machine "+where+": key "+key.Text(), verdict)

		if !certificate.SelfSigned {
			verdict = c.ClassifyAs(subject.ProtocolTLS, subject.UseEndEntity, certinfo.SignatureText(certificate.SignatureAlgorithm, certificate.IssuerKey)+" on "+where,
				certinfo.CertificateSignaturePrimitives(certificate.SignatureAlgorithm))
			f.Judge(certreport.PartMachineSignature, certificate.SHA256Fingerprint, verdict)
			f.NoteItem("Machine "+where+": signature "+certinfo.SignatureText(certificate.SignatureAlgorithm, certificate.IssuerKey), verdict)
		}

		for j := range certificate.Chain {
			link := &certificate.Chain[j]
			use, role := subject.UseCertificateAuthorityIntermediate, "intermediate CA certificate "
			if link.Root {
				use, role = subject.UseCertificateAuthorityRoot, "root CA certificate "
			}
			role += certinfo.FriendlyNames(link.Subject)
			key := &link.PublicKey
			verdict := c.ClassifyAs(subject.ProtocolTLS, use, key.Text()+" in "+role,
				certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve))
			f.Judge(link.KeyPart(), link.SHA256Fingerprint, verdict)
			if !link.Root {
				f.NoteItem("Machine "+where+": "+role+" key "+key.Text(), verdict)
				sig := c.ClassifyAs(subject.ProtocolTLS, use, certinfo.SignatureName(link.SignatureAlgorithm)+" on "+role,
					certinfo.CertificateSignaturePrimitives(link.SignatureAlgorithm))
				f.Judge(certreport.PartChainIntermediateSig, link.SHA256Fingerprint, sig)
				f.NoteItem("Machine "+where+": "+role+" signature "+certinfo.SignatureName(link.SignatureAlgorithm), sig)
			}
		}
	}
}

// AnswerEntries gives each certificate its post-quantum answer
// (subject.Answering).
func (Subject) AnswerEntries(report *hostreport.Report) {
	for i := range report.Certificates {
		c := &report.Certificates[i]
		c.PostQuantum, c.Why = postQuantumAnswer(report.Trust, *c)
	}
}

// Readiness gives the certificates' entries in the readiness summary.
// Expired ones are not counted.
func (Subject) Readiness(report *hostreport.Report) []hostreport.PQPart {
	return certificateParts(report.Certificates)
}

// Draw lists the machine's own certificates: each with its key, signature,
// where its private key is and whether it is post-quantum.
func (Subject) Draw(report *hostreport.Report, v *judgement.Report, _ *hostreport.PQReadiness, d subject.Drawing) {
	d.Heading("MACHINE CERTIFICATES")
	d.Explain("The certificates that identify this machine, such as those of its web, mail or remote desktop servers.")
	for _, c := range report.Certificates {
		title := certinfo.FriendlyNames(c.Subject) // saved by an earlier version, it may hold a long number
		if c.FriendlyName != "" {
			title += " (" + c.FriendlyName + ")"
		}
		d.Subheading(title)
		rows := [][]string{
			{"Store:", c.Store + " (" + owner(c) + ")"},
			{"Issuer:", certinfo.FriendlyNames(c.Issuer)},
			{"Valid:", formatDate(c.NotBefore) + " to " + formatDate(c.NotAfter)},
		}
		if c.Expired {
			rows[2][1] += " (expired: not judged)"
		}
		if len(c.Uses) > 0 {
			rows = append(rows, []string{"Uses:", strings.Join(c.Uses, ", ")})
		}
		// An expired certificate is not judged, nor are its issuers, though
		// another certificate may share one of them.
		judged := v
		if c.Expired {
			judged = nil
		}
		key := c.PublicKey
		rows = append(rows, []string{"Key:", certinfo.KeyText(key.Algorithm, int(key.Bits), key.Curve) + d.VerdictSuffix(judged.Of(certreport.PartMachineKey, c.SHA256Fingerprint))})
		if c.SelfSigned {
			rows = append(rows, []string{"Signature:", "self-signed"})
		} else {
			rows = append(rows, []string{"Signature:", certinfo.SignatureName(c.SignatureAlgorithm) + d.VerdictSuffix(judged.Of(certreport.PartMachineSignature, c.SHA256Fingerprint))})
		}
		for _, link := range c.Chain {
			what := "intermediate"
			if link.Root {
				what = "root"
			}
			// A root's key is judged under TRUST STORES, and its own
			// signature is not relied on; an intermediate's key and
			// signature are judged here.
			keyWords := certinfo.KeyText(link.PublicKey.Algorithm, int(link.PublicKey.Bits), link.PublicKey.Curve)
			signature := certinfo.SignatureName(link.SignatureAlgorithm)
			if !link.Root {
				keyWords += d.VerdictSuffix(judged.Of(link.KeyPart(), link.SHA256Fingerprint))
				signature += d.VerdictSuffix(judged.Of(certreport.PartChainIntermediateSig, link.SHA256Fingerprint))
			}
			rows = append(rows, []string{"Issuer above:", certinfo.FriendlyNames(link.Subject) + " (" + what + ", key " + keyWords + ", signature " + signature + ")"})
		}
		if !c.ChainComplete && !c.SelfSigned {
			rows = append(rows, []string{"Chain:", "incomplete: the next issuer is not in this machine's stores"})
		}
		for _, s := range c.UsedBy {
			rows = append(rows, []string{"Used by:", s.Service + " (named in " + s.Config + ")" + serviceUseText(s)})
		}
		rows = append(rows, []string{"Private key:", c.KeyLocation + providerText(c.KeyProvider)})
		rows = append(rows, []string{"Post-quantum:", d.AnswerText(c.PostQuantum) + " (" + c.Why + ")"})
		d.Table(4, rows)
	}
}

// formatDate shows a date the way every report does.
func formatDate(t time.Time) string { return t.UTC().Format("2006-01-02") }

// serviceUseText says whether a service was running: " - listening on 443,
// 80", " - running", " - not running", or nothing if that was not checked.
func serviceUseText(s certreport.Service) string {
	switch s.Use {
	case hostreport.UseListening:
		ports := []string{}
		for _, port := range s.Ports {
			ports = append(ports, strconv.Itoa(port))
		}
		return " - listening on " + strings.Join(ports, ", ")
	case hostreport.UseRunning:
		return " - running"
	case hostreport.UseNotSeen:
		return " - not running"
	}
	return ""
}

// providerText is " (provider)", or nothing.
func providerText(provider string) string {
	if provider == "" {
		return ""
	}
	return " (" + provider + ")"
}

// owner says whose a certificate is: the account, or the running container
// it is in.
func owner(c certreport.MachineCertificate) string {
	if c.Container != "" {
		return "in " + c.Container
	}
	return c.Owner
}

// AddToCBOM adds the machine's own certificates, each with the issuers
// above it that were found, as certificate components (the same kind a
// server's chain gives, so the environment CBOM shares a certificate
// between the machine that holds it and the server that sends it). A host
// property for each says where it is, where its private key is, which
// service uses it and whether that service was running.
func (Subject) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	for _, c := range report.Certificates {
		issuer := ""
		if len(c.Chain) > 0 {
			issuer = c.Chain[0].SHA256Fingerprint
		}
		ref := b.AddCertificate(subject.CertificateComponent{
			Name:               certificateName(c.Subject, c.SHA256Fingerprint),
			Subject:            c.Subject,
			Issuer:             c.Issuer,
			NotBefore:          c.NotBefore,
			NotAfter:           c.NotAfter,
			SerialNumber:       c.SerialNumber,
			DNSNames:           c.DNSNames,
			SubjectKeyID:       c.SubjectKeyID,
			AuthorityKeyID:     c.AuthorityKeyID,
			Details:            &c.Details,
			Key:                c.PublicKey,
			SignatureAlgorithm: c.SignatureAlgorithm,
			IssuerKey:          c.IssuerKey,
			Fingerprint:        c.SHA256Fingerprint,
			IssuerFingerprint:  issuer,
			IssuerMatch:        "found in this machine's certificate stores",
		})
		// The issuers above it, each pointing at the next.
		for i, link := range c.Chain {
			next := ""
			if i+1 < len(c.Chain) {
				next = c.Chain[i+1].SHA256Fingerprint
			}
			key := link.PublicKey
			b.AddCertificate(subject.CertificateComponent{
				Name:               certificateName(link.Subject, link.SHA256Fingerprint),
				Subject:            link.Subject,
				Issuer:             link.Issuer,
				NotBefore:          link.NotBefore,
				NotAfter:           link.NotAfter,
				SerialNumber:       link.SerialNumber,
				SubjectKeyID:       link.SubjectKeyID,
				AuthorityKeyID:     link.AuthorityKeyID,
				Details:            &link.Details,
				Key:                key,
				SignatureAlgorithm: link.SignatureAlgorithm,
				IssuerKey:          issuerKeyAbove(c.Chain, i, &key, link.Root),
				Fingerprint:        link.SHA256Fingerprint,
				IssuerFingerprint:  next,
				IssuerMatch:        "found in this machine's certificate stores",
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
		b.AddMachineProperty(subject.Property{Name: "clavesight:machine-certificate", Value: text})
	}
}

// certificateName names a certificate by its subject, or, when that is
// empty (many certificates now have no subject), by the start of its
// fingerprint.
func certificateName(name, fingerprint string) string {
	switch {
	case name != "":
		return name
	case len(fingerprint) > 16:
		return "SHA-256 " + fingerprint[:16] + "..."
	}
	return "(no name)"
}

// issuerKeyAbove is the key that signed link i of a chain: the next link's,
// a root's own, or none if the chain stops there.
func issuerKeyAbove(chain []certreport.Link, i int, own *certinfo.PublicKeyReport, root bool) *certinfo.PublicKeyReport {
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

// inContainer is ", in <container>" for a certificate in a running container.
func inContainer(c certreport.MachineCertificate) string {
	if c.Container == "" {
		return ""
	}
	return ", in " + c.Container
}

// MarkUse (subject.AfterRunning) says, for each service a certificate is configured for,
// whether it was running: a process of the service's program is (and on
// which ports it listens). processes is nil when running programs were not
// read. "Not seen" means something only if everything could be seen.
// signs are the signs of each certificate's services, in the report's
// order (DescribeIn).
func (Subject) MarkUse(report *hostreport.Report, work *subject.Workspace, hostProcesses *processreport.Result) {
	kept, ok := stateSlot.Kept(work)
	if !ok {
		return
	}
	signs, containerRuns := kept.signs, kept.containerRuns
	hostComplete := hostProcesses != nil && report.Machine.Administrator.IsYes() && hostProcesses.Hidden == 0
	for i := range report.Certificates {
		// A certificate in a container is judged by what runs in that
		// container.
		processes, complete := hostProcesses, hostComplete
		if name := report.Certificates[i].Container; name != "" {
			processes = containerRuns[name]
			complete = processes != nil && processes.Hidden == 0
		}
		if processes == nil {
			continue
		}
		for j := range report.Certificates[i].UsedBy {
			service, sign := &report.Certificates[i].UsedBy[j], signs[i][j]
			ports := map[int]bool{}
			seen := false
			for _, process := range processes.Processes {
				// A service with no program of its own is told by its port.
				if len(sign.programs) == 0 && slices.Contains(process.Ports, sign.port) {
					seen, ports[sign.port] = true, true
				}
				if !isProgram(process.Program, sign.programs) {
					continue
				}
				seen = true
				for _, port := range process.Ports {
					ports[port] = true
				}
			}
			if len(sign.programs) == 0 && slices.Contains(processes.KernelPorts, sign.port) {
				seen, ports[sign.port] = true, true
			}
			switch {
			case len(ports) > 0:
				service.Use = hostreport.UseListening
				for port := range ports {
					service.Ports = append(service.Ports, port)
				}
				sort.Ints(service.Ports)
			case seen:
				service.Use = hostreport.UseRunning
			case complete:
				service.Use = hostreport.UseNotSeen
			}
		}
	}
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionCertificates }
