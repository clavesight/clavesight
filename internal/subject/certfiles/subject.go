// Package certfiles is the subject for the certificate and private key
// files found on disk, and the machine's other Windows certificate stores.
package certfiles

// The certificate and key files as a subject (see package subject): reading
// is in collect.go; this file notes the files during the disk search, judges
// what was read, draws the three sections (CERTIFICATE FILES, WINDOWS
// CERTIFICATE STORES, PRIVATE KEY FILES) and adds the CBOM components.

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/scan/host/certificates"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/keyfiles"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/machinecerts"
	"github.com/clavesight/clavesight/internal/subject/truststore"
)

// Name is the subject's name.
const Name = "certificate-files"

// Subject is the certificate and key files found on disk, and the machine's
// other Windows certificate stores. It holds nothing.
type Subject struct{}

var (
	_ subject.Host     = Subject{}
	_ subject.Needing  = Subject{}
	_ subject.Placed   = Subject{}
	_ subject.Searcher = Subject{}
	_ subject.Showing  = Subject{}
)

// Place says the sections are drawn after the machine's own certificates,
// where they always were (see subject.Placed).
func (Subject) Place() subject.Place { return subject.PlaceAfterConfigs }

func (Subject) Name() string { return Name }

// Needs (subject.Needing): the certificates already listed as trusted roots
// or as the machine's own are left out here.
func (Subject) Needs() []string { return []string{truststore.Name, machinecerts.Name} }

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Subject) Shown() subject.Shown {
	return subject.Shown{
		Starts:   []string{"Certificate file ", "Certificate in Windows store ", "Private key file "},
		Contains: []string{" root CA certificates in "}, // the ones that count them (noteQuantumRoots)
	}
}

// ReadinessAnswer is empty: the inventory gives no readiness answer.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

// Readiness gives no parts: none of this changes the machine's answers.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// Present says whether there is anything to show.
func (Subject) Present(report *hostreport.Report) bool {
	return len(report.CertificateFiles) > 0 || len(report.FilesLeftOut) > 0 || len(report.KeyFiles) > 0 ||
		len(report.StoreCertificates) > 0 || len(report.StoreCertificatesLeftOut) > 0
}

// Search notes the files whose names suit the inventory, to be read once the
// trust stores and the machine's certificates are known, or counts them as
// left out by where they are.
func (Subject) Search(_ *hostreport.Report, _ string, found subject.Found) subject.Search {
	return &search{found: found}
}

// search is the inventory's part of one disk search.
type search struct{ found subject.Found }

// ByName never picks a file out: the files noted are also read by others.
func (*search) ByName(string, string, fs.DirEntry) subject.Outcome { return subject.Continue }

// Inspect looks at a regular file whose name suits the inventory.
func (s *search) Inspect(path, _ string, entry fs.DirEntry) {
	if !entry.Type().IsRegular() || !(certificates.MayBeCertificateFile(path) || keyfiles.MayBeKey(path)) {
		return
	}
	reason := ""
	switch {
	case truststore.MayBeBundle(path) || truststore.IsRubyGemsCertificate(path):
		reason = leftTrustLists
	case containers.Top(path) != "":
		reason = leftContainers
	default:
		reason = leftOutByFolder(path)
	}
	if reason != "" {
		s.found.Note(leftOutTopic+subject.Topic(reason), path)
		return
	}
	s.found.Note(FileTopic, path)
}

// Finish has nothing to do.
func (*search) Finish() {}

// Judge classifies the certificates and private keys found in files. A
// certificate's key is judged by its role (a self-signed CA is a root,
// another CA an intermediate, the rest end-entities), and its signature too
// unless it is self-signed. Expired certificates are listed and not judged,
// as the machine's are.
//
// Root CA certificates that fail only because their key is
// quantum-vulnerable (judgement.RootKeyReason) are counted in one finding for
// the files, and another for the Windows stores, rather than one finding
// each: only their CAs can replace them, and a machine can hold many. The
// tables still list every one. A single such certificate is named.
func (Subject) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for _, list := range []struct {
		certificates []certreport.CertificateFile
		where        string
	}{{report.CertificateFiles, "in files"}, {report.StoreCertificates, "in Windows certificate stores"}} {
		var roots []quantumRoot
		for i := range list.certificates {
			if root, ok := judgeCertificateFile(&list.certificates[i], c, f); ok {
				roots = append(roots, root)
			}
		}
		noteQuantumRoots(roots, list.where, f)
	}
	for i := range report.KeyFiles {
		judgeKeyFile(&report.KeyFiles[i], c, f)
	}
}

// quantumRoot is a root CA certificate whose finding is held back, so that
// there can be one for several (see Judge).
type quantumRoot struct {
	item, problem, fingerprint string
	verdict                    judgement.Verdict
}

// noteQuantumRoots makes the findings for the roots judgeCertificateFile held
// back: one that counts them (by fingerprint, as one certificate can be in
// several files), or the root's own if there is only one.
func noteQuantumRoots(roots []quantumRoot, where string, f subject.HostFindings) {
	distinct := map[string]bool{}
	for _, root := range roots {
		distinct[root.fingerprint] = true
	}
	switch {
	case len(distinct) > 1:
		f.NoteItem(fmt.Sprintf("%d root CA certificates %s", len(distinct), where),
			judgement.Because(judgement.NonCompliant, judgement.RootKeyReason))
	case len(roots) > 0:
		for _, root := range roots {
			f.NoteAbout(root.item, root.problem, root.verdict)
		}
	}
}

// judgeCertificateFile classifies one certificate found in a file or a
// Windows store. If it is a root CA certificate that fails only for its
// quantum-vulnerable key, it does not note the finding but returns it, with
// true, for the caller to count.
func judgeCertificateFile(c *certreport.CertificateFile, classify subject.Classifier, f subject.HostFindings) (quantumRoot, bool) {
	if c.PublicKey == nil || c.Expired {
		return quantumRoot{}, false
	}
	use, role := subject.UseEndEntity, "certificate "
	switch {
	case c.CA && c.SelfSigned:
		use, role = subject.UseCertificateAuthorityRoot, "root CA certificate "
	case c.CA:
		use, role = subject.UseCertificateAuthorityIntermediate, "intermediate CA certificate "
	}
	item := certreport.CertificateFileItem(*c)
	key := c.PublicKey
	verdict := classify.ClassifyAs(subject.ProtocolTLS, use, key.Text()+" in "+role+c.Subject,
		certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve))
	f.Judge(certreport.PartCertificateFileKey, c.SHA256Fingerprint, verdict)
	if use == subject.UseCertificateAuthorityRoot && verdict.FailsOnlyFor(judgement.RootKeyReason) {
		return quantumRoot{item, "key " + key.Text(), c.SHA256Fingerprint, verdict}, true
	}
	f.NoteAbout(item, "key "+key.Text(), verdict)
	if !c.SelfSigned {
		verdict = classify.ClassifyAs(subject.ProtocolTLS, use, certinfo.SignatureName(c.SignatureAlgorithm)+" on "+role+c.Subject,
			certinfo.CertificateSignaturePrimitives(c.SignatureAlgorithm))
		f.Judge(certreport.PartCertificateFileSig, c.SHA256Fingerprint, verdict)
		f.NoteAbout(item, "signature "+certinfo.SignatureName(c.SignatureAlgorithm), verdict)
	}
	return quantumRoot{}, false
}

// judgeKeyFile classifies one private key file.
func judgeKeyFile(k *certreport.KeyFile, classify subject.Classifier, f subject.HostFindings) {
	if k.Algorithm == "" || strings.HasPrefix(k.Algorithm, "not known") {
		return // encrypted PKCS #8: the kind of key is not known
	}
	protocol := subject.ProtocolTLS
	if k.SSHType != "" {
		protocol = subject.ProtocolSSH
	}
	text := certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve)
	verdict := classify.ClassifyAs(protocol, subject.UseEndEntity, text+" in key file "+k.Path,
		certinfo.KeyPrimitives(k.Algorithm, int(k.Bits), k.Curve))
	f.Judge(certreport.PartKeyFile, certreport.KeyFileItem(k.Path, text), verdict)
	f.NoteAbout(certreport.KeyFileName(*k), "key "+text, verdict)
}

// Draw writes the sections that have something to show, one compact row
// for each certificate or key, then what was left out.
func (Subject) Draw(report *hostreport.Report, v *judgement.Report, _ *hostreport.PQReadiness, d subject.Drawing) {
	drawCertificateFiles(report, v, d)
	drawStoreCertificates(report, v, d)
	drawKeyFiles(report.KeyFiles, v, d)
}

// drawCertificateFiles lists the certificates found in files.
func drawCertificateFiles(report *hostreport.Report, v *judgement.Report, d subject.Drawing) {
	if len(report.CertificateFiles) == 0 && len(report.FilesLeftOut) == 0 {
		return
	}
	d.Heading("CERTIFICATE FILES")
	d.Explain("The disk search found these certificates in files. They are an inventory of what is on disk, beyond the certificates " +
		"the machine presents. They do not change the Certificates answer.")
	rows := [][]string{}
	for _, c := range report.CertificateFiles {
		rows = append(rows, append([]string{c.Path, c.Owner}, certificateCells(c, v, d)...))
	}
	// What the table leaves out is said above it, to be read before it.
	if len(report.FilesLeftOut) > 0 {
		parts := []string{}
		for _, left := range report.FilesLeftOut {
			parts = append(parts, fmt.Sprintf("%d %s", left.Files, left.Reason))
		}
		d.Note("Certificate and key files left out: " + strings.Join(parts, "; ") + ".")
	}
	d.NamedTable(2, []string{"PATH", "OWNER", "SUBJECT", "KEY", "SIGNATURE", "VALID TO", "PRIVATE KEY", d.VerdictColumn()}, rows)
}

// drawStoreCertificates lists the certificates in the machine's other
// Windows certificate stores.
func drawStoreCertificates(report *hostreport.Report, v *judgement.Report, d subject.Drawing) {
	if len(report.StoreCertificates) == 0 && len(report.StoreCertificatesLeftOut) == 0 {
		return
	}
	d.Heading("WINDOWS CERTIFICATE STORES")
	d.Explain("These certificates are in the machine's other certificate stores (users' stores are not read). They are an inventory, " +
		"like CERTIFICATE FILES. They do not change the Certificates answer.")
	rows := [][]string{}
	for _, c := range report.StoreCertificates {
		cells := certificateCells(c, v, d)
		if c.FriendlyName != "" {
			cells[0] += " (" + c.FriendlyName + ")"
		}
		rows = append(rows, append([]string{c.Store}, cells...))
	}
	// What the table leaves out is said above it, to be read before it.
	if len(report.StoreCertificatesLeftOut) > 0 {
		parts := []string{}
		for _, left := range report.StoreCertificatesLeftOut {
			parts = append(parts, fmt.Sprintf("%d %s", left.Certificates, left.Reason))
		}
		d.Note("Certificates left out: " + strings.Join(parts, "; ") + ".")
	}
	d.NamedTable(2, []string{"STORE", "SUBJECT", "KEY", "SIGNATURE", "VALID TO", "PRIVATE KEY", d.VerdictColumn()}, rows)
}

// certificateCells are a certificate's SUBJECT, KEY, SIGNATURE, VALID TO,
// PRIVATE KEY and COMPLIANCE cells, for a certificate file or a store.
func certificateCells(c certreport.CertificateFile, v *judgement.Report, d subject.Drawing) []string {
	if c.NotRead != "" {
		return []string{"not read: " + c.NotRead, "", "", "", c.PrivateKey, ""}
	}
	name := commonNameOf(c.Subject)
	switch {
	case c.CA && c.SelfSigned:
		name += " (root CA)"
	case c.CA:
		name += " (CA)"
	}
	key := ""
	if c.PublicKey != nil {
		key = certinfo.KeyText(c.PublicKey.Algorithm, int(c.PublicKey.Bits), c.PublicKey.Curve)
	}
	signature := "self-signed"
	if !c.SelfSigned {
		signature = certinfo.SignatureName(c.SignatureAlgorithm)
	}
	validTo := formatDate(c.NotAfter)
	if c.Expired {
		validTo += " (expired)"
	}
	return []string{name, key, signature, validTo, c.PrivateKey, verdictCell(c, v, d)}
}

// verdictCell is a certificate's COMPLIANCE cell: its key's and its
// signature's verdicts, as one when they agree.
func verdictCell(c certreport.CertificateFile, v *judgement.Report, d subject.Drawing) string {
	if c.Expired {
		return d.NotAssessed("expired")
	}
	if c.PublicKey == nil {
		return ""
	}
	key := v.Of(certreport.PartCertificateFileKey, c.SHA256Fingerprint)
	signature := v.Of(certreport.PartCertificateFileSig, c.SHA256Fingerprint)
	if c.SelfSigned || signature.Classification == "" || signature.Classification == key.Classification {
		// The key's reasons, then those of the signature's that the key's do
		// not give already.
		reasons := []string{}
		for _, reason := range strings.Split(d.ExtraReasons(key)+"; "+d.ExtraReasons(signature), "; ") {
			if reason != "" && !slices.Contains(reasons, reason) {
				reasons = append(reasons, reason)
			}
		}
		return d.ClassCell(key.Classification, strings.Join(reasons, "; "))
	}
	return "key " + d.ClassCell(key.Classification, d.ExtraReasons(key)) +
		"; signature " + d.ClassCell(signature.Classification, d.ExtraReasons(signature))
}

// drawKeyFiles lists the private key files found.
func drawKeyFiles(keys []certreport.KeyFile, v *judgement.Report, d subject.Drawing) {
	if len(keys) == 0 {
		return
	}
	d.Heading("PRIVATE KEY FILES")
	d.Explain("The disk search found these private keys in files. They are described from their public part only: the secret part " +
		"is never read. A key with its certificate beside it is shown with the certificate (CERTIFICATE FILES); " +
		"SSH servers' host keys are shown with the server.")
	rows := [][]string{}
	for _, k := range keys {
		key := "not known (encrypted)"
		if k.Algorithm != "" {
			key = certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve)
		}
		format := k.Format
		if k.DescribedFrom != "" {
			format += " (described from " + filepath.Base(k.DescribedFrom) + "; the key file was not opened)"
		}
		password := k.Encrypted.YesNo()
		if k.Encrypted == scalar.Unknown {
			password = "not known"
		}
		judged := v.Of(certreport.PartKeyFile, certreport.KeyFileItem(k.Path, certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve)))
		rows = append(rows, []string{k.Path, k.Owner, key, format, password, d.ExtraReasonsCell(judged)})
	}
	d.NamedTable(2, []string{"PATH", "OWNER", "KEY", "FORMAT", "PASSWORD", d.VerdictColumn()}, rows)
}

// formatDate shows a date the way every report does.
func formatDate(t time.Time) string { return t.UTC().Format("2006-01-02") }

// commonNameOf is a distinguished name's common name if it has one, or the
// whole name.
func commonNameOf(name string) string {
	for _, part := range strings.Split(name, ",") {
		if value, ok := strings.CutPrefix(part, "CN="); ok {
			return value
		}
	}
	if name == "" {
		return "(no subject)"
	}
	return name
}

// AddToCBOM adds the certificates found in files or in the machine's other
// Windows stores, each saying on the machine where it is
// (clavesight:certificate-file, or clavesight:store-certificate); their
// issuers are not looked for, as they are an inventory. Then the private key
// files, from their public part (the secret is never read): the kind of
// key, its size, and for SSH keys the public key's fingerprint.
func (Subject) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	addCertificateFiles(report.CertificateFiles, b)
	addCertificateFiles(report.StoreCertificates, b)
	for _, k := range report.KeyFiles {
		text := k.Path + " (" + k.Owner + ", " + k.Format
		if k.Encrypted != scalar.Unknown {
			text += ", password: " + k.Encrypted.YesNo()
		}
		text += ")"
		if k.Algorithm != "" && !strings.HasPrefix(k.Algorithm, "not known") {
			ref := b.AddPublicKey(subject.KeyComponent{
				Ref: "private-key:" + k.Path, Name: k.Path, ID: k.SHA256Fingerprint,
				Algorithm: k.Algorithm, Bits: int(k.Bits), Curve: k.Curve, Private: true,
			})
			text = ref + " in " + text
		} else {
			text += ": the kind of key is not known without the password"
		}
		b.AddMachineProperty(subject.Property{Name: "clavesight:key-file", Value: text})
	}
}

var _ subject.Referring = Subject{}

// MachineRefs says that a machine depends on its private keys, which are its
// own: the same path on another machine holds another key (subject.Referring).
func (Subject) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: "private-key:", PerMachine: true}}
}

// addCertificateFiles adds certificates found in files or Windows stores.
func addCertificateFiles(files []certreport.CertificateFile, b subject.CBOM) {
	for _, c := range files {
		text := ""
		if c.NotRead != "" {
			text = c.Path + " (" + c.Owner + ", " + c.Format + "): not read: " + c.NotRead
		} else {
			key := certinfo.PublicKeyReport{}
			if c.PublicKey != nil {
				key = *c.PublicKey
			}
			ref := b.AddCertificate(subject.CertificateComponent{
				Name:               certinfo.CertificateName(c.Subject, nil, c.SHA256Fingerprint),
				Subject:            c.Subject,
				Issuer:             c.Issuer,
				NotBefore:          c.NotBefore,
				NotAfter:           c.NotAfter,
				SerialNumber:       c.SerialNumber,
				Key:                key,
				SignatureAlgorithm: c.SignatureAlgorithm,
				Fingerprint:        c.SHA256Fingerprint,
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
		b.AddMachineProperty(subject.Property{Name: name, Value: text})
	}
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionCertificates }
