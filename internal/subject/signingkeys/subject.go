// Package signingkeys is the software-signing keys subject (see package
// subject): the keys the machine trusts to sign the software it installs or
// starts. They are the package managers' keys (apt, rpm, FreeBSD's pkg),
// Secure Boot's (the firmware's PK, KEK, db and Machine Owner Keys) and the
// Linux kernel's (the keys that sign modules). Whoever holds one can have
// software of their choosing installed or started, and they last for years,
// so they are graded with the policy's "software-signing" rules; only their
// publishers can replace them with post-quantum keys.
//
// The readers are in this package's other files (apt.go, rpm.go, pkg.go,
// efi.go, kernel.go ...); collect.go puts what they read in the report; this
// file judges it, draws the three sections and adds the CBOM components.
package signingkeys

import (
	"fmt"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/signingreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name.
const Name = "signing-keys"

// The policy's names for the rules these keys are judged by (a test checks
// they still match the policy's constants).
const (
	useSoftwareSigning = subject.UseSoftwareSigning
)

// Subject is the software-signing keys as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host    = Subject{}
	_ subject.Placed  = Subject{}
	_ subject.Showing = Subject{}
)

// Late says the sections come just before the Java installations (see
// subject.Placed).
func (Subject) Place() subject.Place { return subject.PlaceLate }

func (Subject) Name() string { return Name }

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Subject) Shown() subject.Shown {
	return subject.Shown{
		Starts:   []string{"Package signing key (", "Secure Boot ", "Kernel key in ", "Kernel module signatures"},
		Contains: []string{" package-signing keys ("}, // the one that counts them (noteHeldKeys)
	}
}

// ReadinessAnswer is empty: the keys give no readiness answer of their own.
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *hostreport.Report) bool {
	return len(report.SigningKeys) > 0 || len(report.UnsignedRepositories) > 0 ||
		report.SecureBoot != nil || report.KernelKeys != nil
}

// Readiness gives no parts.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// Judge classifies the package-signing keys, Secure Boot's and the kernel's
// as "software-signing" keys.
//
// Package-signing keys that fail only because they are quantum-vulnerable
// (judgement.PublisherKeyReason) are counted in one finding for each package
// manager, rather than one finding each: only the publisher can replace
// them, and a machine can trust dozens. The table still lists every key. A
// manager with a single such key has it named.
func (Subject) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	held := map[string][]heldKey{} // by package manager
	managers := []string{}
	for i := range report.SigningKeys {
		if key, ok := judgeSigningKey(&report.SigningKeys[i], c, f); ok {
			if _, seen := held[key.manager]; !seen {
				managers = append(managers, key.manager)
			}
			held[key.manager] = append(held[key.manager], key)
		}
	}
	for _, manager := range managers {
		noteHeldKeys(manager, held[manager], f)
	}
	if report.SecureBoot != nil {
		for i := range report.SecureBoot.Keys {
			judgeSecureBootKey(&report.SecureBoot.Keys[i], c, f)
		}
	}
	if report.KernelKeys != nil {
		judgeKernelKeys(report.KernelKeys, c, f)
	}
}

// judgeKernelKeys classifies the kernel's trusted keys as "software-signing"
// keys, and the hash its modules are signed with. An RSA key whose size is
// not known (the kernel does not show it) is judged as RSA only.
func judgeKernelKeys(k *signingreport.KernelKeys, c subject.Classifier, f subject.HostFindings) {
	if k.Hash != "" {
		verdict := c.Classify(subject.ProtocolTLS, k.Hash, []string{k.Hash})
		f.Judge(signingreport.PartKernelHash, k.Hash, verdict)
		f.NoteAbout("Kernel module signatures", "hash "+k.Hash, verdict)
	}
	for i := range k.Keys {
		key := &k.Keys[i]
		primitives := certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve)
		if key.Algorithm == "RSA" && key.Bits == 0 {
			primitives = []string{"RSA"}
		}
		text := certinfo.KeyText(key.Algorithm, int(key.Bits), key.Curve)
		verdict := c.ClassifyAs(subject.ProtocolTLS, useSoftwareSigning, text+" in "+kernelKeyItem(*key), primitives)
		f.Judge(signingreport.PartKernelKey, signingreport.KernelKeyItem(key.Keyring, key.Name, text), verdict)
		f.NoteAbout(kernelKeyItem(*key), "key "+text, verdict)
	}
}

// kernelKeyItem names a kernel key in the findings ("Kernel key in
// .builtin_trusted_keys (AlmaLinux kernel signing key)").
func kernelKeyItem(k signingreport.KernelKey) string {
	return "Kernel key in " + k.Keyring + " (" + k.Name + ")"
}

// judgeSigningKey classifies a package-signing key as a "software-signing"
// key. Expired and revoked keys sign nothing the machine accepts and are not
// classified.
//
// A key that fails only for being quantum-vulnerable does not get its finding
// noted: it is returned, with true, for Judge to count.
func judgeSigningKey(k *signingreport.Key, c subject.Classifier, f subject.HostFindings) (heldKey, bool) {
	if k.Algorithm == "" || k.Expired || k.Revoked {
		return heldKey{}, false
	}
	text := certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve)
	verdict := c.ClassifyAs(subject.ProtocolTLS, useSoftwareSigning, text+" "+signingKeyItem(*k),
		certinfo.KeyPrimitives(k.Algorithm, int(k.Bits), k.Curve))
	f.Judge(signingreport.PartSigningKey, signingreport.KeyItem(*k, text), verdict)
	if verdict.FailsOnlyFor(judgement.PublisherKeyReason) {
		return heldKey{k.Manager, k.Fingerprint, signingKeyItem(*k), "key " + text, verdict}, true
	}
	f.NoteAbout(signingKeyItem(*k), "key "+text, verdict)
	return heldKey{}, false
}

// heldKey is a package-signing key whose finding is held back, so that there
// can be one for several (see Judge).
type heldKey struct {
	manager, fingerprint, item, problem string
	verdict                             judgement.Verdict
}

// noteHeldKeys makes the finding for a package manager's held keys: one that
// counts them (by fingerprint, as a key can be in several keyrings), or the
// key's own if there is only one.
func noteHeldKeys(manager string, keys []heldKey, f subject.HostFindings) {
	distinct := map[string]bool{}
	for _, key := range keys {
		distinct[key.fingerprint+key.item] = true
	}
	if len(distinct) > 1 {
		f.NoteItem(fmt.Sprintf("%d package-signing keys (%s)", len(distinct), manager),
			judgement.Because(judgement.NonCompliant, judgement.PublisherKeyReason))
		return
	}
	for _, key := range keys {
		f.NoteAbout(key.item, key.problem, key.verdict)
	}
}

// judgeSecureBootKey classifies a Secure Boot key, past its end date or not:
// firmware does not check dates. Only the key is classified: the certificate
// is trusted because it is in the variable, not because of its signature, as
// for a root.
func judgeSecureBootKey(k *signingreport.SecureBootKey, c subject.Classifier, f subject.HostFindings) {
	if k.PublicKey == nil {
		return
	}
	text := k.PublicKey.Text()
	verdict := c.ClassifyAs(subject.ProtocolTLS, useSoftwareSigning, text+" in "+secureBootKeyItem(*k),
		certinfo.KeyPrimitives(k.PublicKey.Algorithm, int(k.PublicKey.Bits), k.PublicKey.Curve))
	f.Judge(signingreport.PartSecureBootKey, signingreport.SecureBootItem(k.Variable, k.SHA256Fingerprint), verdict)
	f.NoteAbout(secureBootKeyItem(*k), "key "+text, verdict)
}

// signingKeyItem names a package-signing key in the findings ("Package
// signing key (apt) 6ED0E7B82643E131 (Debian Archive Automatic Signing
// Key...)").
func signingKeyItem(k signingreport.Key) string {
	id := shortFingerprint(k.Fingerprint) // as the table gives it
	if id == "" && len(k.TrustedBy) > 0 {
		id = k.TrustedBy[0].File
	}
	item := "Package signing key (" + k.Manager + ") " + id
	if k.Name != "" {
		item += " (" + k.Name + ")"
	}
	return item
}

// secureBootKeyItem names a Secure Boot key in the findings ("Secure Boot db
// key (Microsoft Windows Production PCA 2011)").
func secureBootKeyItem(k signingreport.SecureBootKey) string {
	name := certinfo.ShortName(k.Subject)
	if name == "" {
		name = k.Kind + " key " + k.SHA256Fingerprint[:min(16, len(k.SHA256Fingerprint))]
	}
	return "Secure Boot " + k.Variable + " key (" + name + ")"
}

// Draw writes the three sections: the package-signing keys, Secure Boot and
// the kernel's module signing.
func (s Subject) Draw(report *hostreport.Report, v *judgement.Report, r *hostreport.PQReadiness, d subject.Drawing) {
	for _, section := range s.Sections() {
		s.DrawIn(section, report, v, r, d)
	}
}

// Sections says that the package-signing keys are drawn with the other keys
// and certificates, and secure boot and kernel module signing with the disk.
func (Subject) Sections() []subject.Section {
	return []subject.Section{subject.SectionCertificates, subject.SectionDiskBoot}
}

// DrawIn draws the part of the subject that belongs in a section.
func (Subject) DrawIn(section subject.Section, report *hostreport.Report, v *judgement.Report, _ *hostreport.PQReadiness, d subject.Drawing) {
	if section == subject.SectionCertificates {
		drawSigningKeys(report, v, d)
		return
	}
	drawSecureBoot(report.SecureBoot, v, d)
	drawKernelKeys(report.KernelKeys, v, d)
}

// drawSigningKeys lists the package-signing keys.
func drawSigningKeys(report *hostreport.Report, v *judgement.Report, d subject.Drawing) {
	if len(report.SigningKeys) == 0 && len(report.UnsignedRepositories) == 0 {
		return
	}
	d.Heading("PACKAGE-SIGNING KEYS")
	d.Explain("The package manager trusts these keys to sign the packages it installs. Whoever holds one can have " +
		"software of their choosing installed, and they last for years. Only the publisher (the distribution or " +
		"vendor) can replace one with a post-quantum key. Expired and revoked keys are listed but not judged.")
	rows := [][]string{}
	for _, k := range report.SigningKeys {
		key := "not known: " + k.NotRead
		if k.Algorithm != "" {
			key = certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve)
			if k.NotRead != "" {
				key += " (" + k.NotRead + ")"
			}
		}
		name := k.Name
		if k.Subkey {
			name = "signing subkey of " + name
		}
		expires := "never"
		switch {
		case k.Algorithm == "":
			expires = ""
		case !k.Expires.IsZero():
			expires = formatDate(k.Expires)
		}
		judged := v.Of(signingreport.PartSigningKey, signingreport.KeyItem(k, certinfo.KeyText(k.Algorithm, int(k.Bits), k.Curve)))
		verdict := signingVerdict(d, judged)
		switch {
		case k.Revoked:
			verdict = d.NotAssessed("revoked")
		case k.Expired:
			verdict = d.NotAssessed("expired")
			expires += " (expired)"
		}
		rows = append(rows, []string{k.Manager, key, name, shortFingerprint(k.Fingerprint), expires, trustedByText(k.TrustedBy), verdict})
	}
	// What the table leaves out is said above it, to be read before it.
	if len(report.UnsignedRepositories) > 0 {
		d.Note("Repositories whose packages are not checked at all (their settings turn the check off, or do not ask for it): " +
			strings.Join(report.UnsignedRepositories, ", ") + ".")
	}
	d.NamedTable(2, []string{"MANAGER", "KEY", "NAME", "KEY ID", "EXPIRES", "FOUND IN", d.VerdictColumn()}, rows)
}

// drawSecureBoot lists Secure Boot's state and keys.
func drawSecureBoot(s *signingreport.SecureBoot, v *judgement.Report, d subject.Drawing) {
	if s == nil {
		return
	}
	d.Heading("SECURE BOOT")
	d.Explain("The firmware trusts these keys to start the machine: PK (the machine owner's, usually its maker), KEK " +
		"(may change the lists), db (boot software must be signed by one of these) and, on Linux, shim's Machine Owner Keys " +
		"(`MokListRT`). The firmware does not check end dates, so certificates past theirs still work, and are judged.")
	state := "Secure Boot: " + s.State
	if s.Note != "" {
		state += " (" + s.Note + ")"
	}
	d.Line(2, state)
	// What the list leaves out is counted above it, to be read before it.
	counts := []string{}
	if s.AllowedHashes > 0 {
		counts = append(counts, fmt.Sprintf("%d boot programs allowed by their hash (db)", s.AllowedHashes))
	}
	if s.RefusedHashes > 0 {
		counts = append(counts, fmt.Sprintf("%d boot programs refused by their hash (dbx)", s.RefusedHashes))
	}
	if s.RefusedCertificates > 0 {
		counts = append(counts, fmt.Sprintf("%d certificates refused (dbx)", s.RefusedCertificates))
	}
	if len(counts) > 0 {
		d.Note(strings.Join(counts, "; ") + ".")
	}
	if len(s.Keys) > 0 {
		rows := [][]string{}
		for _, k := range s.Keys {
			subjectName, key, validTo, verdict := "not read: "+k.NotRead, "", "", ""
			if k.NotRead == "" {
				subjectName = commonNameOf(k.Subject)
				if k.Kind == "RSA-2048" {
					subjectName = "a bare RSA key, no certificate"
				}
				if k.PublicKey != nil { // a record from a damaged file may lack it
					key = certinfo.KeyText(k.PublicKey.Algorithm, int(k.PublicKey.Bits), k.PublicKey.Curve)
				}
				if !k.NotAfter.IsZero() {
					validTo = formatDate(k.NotAfter)
					if k.PastNotAfter {
						validTo += " (passed)"
					}
				}
				verdict = signingVerdict(d, v.Of(signingreport.PartSecureBootKey, signingreport.SecureBootItem(k.Variable, k.SHA256Fingerprint)))
			}
			rows = append(rows, []string{k.Variable, k.Owner, subjectName, key, validTo, verdict})
		}
		d.NamedTable(2, []string{"LIST", "OWNER", "SUBJECT", "KEY", "VALID TO", d.VerdictColumn()}, rows)
	}
}

// drawKernelKeys shows how the Linux kernel checks its modules, and the keys
// it trusts.
func drawKernelKeys(k *signingreport.KernelKeys, v *judgement.Report, d subject.Drawing) {
	if k == nil {
		return
	}
	d.Heading("KERNEL MODULE SIGNING")
	d.Explain("This section shows how the Linux kernel checks the modules (drivers) it loads, and the keys in its keyrings: built into " +
		"the kernel, added later, the Machine Owner Keys (`.machine`), the firmware's (`.platform`) and those for file " +
		"signatures (`.ima`). A key that signs modules can put code into the running kernel. The kernel does not show " +
		"the size of its RSA keys.")
	signatures := "Module signatures: " + k.ModuleSignatures
	if k.RequiredBy != "" {
		signatures += " (by " + k.RequiredBy + ")"
	}
	if k.Hash != "" {
		signatures += "; signed with " + k.Hash + ": " + d.ExtraReasonsCell(v.Of(signingreport.PartKernelHash, k.Hash))
	}
	d.Line(2, signatures+" (kernel "+k.Kernel+")")
	// What the list leaves out is said above it, to be read before it.
	notes := []string{}
	if k.Refused > 0 {
		notes = append(notes, fmt.Sprintf("%d keys or hashes refused (.blacklist)", k.Refused))
	}
	if k.Note != "" {
		notes = append(notes, k.Note)
	}
	if len(notes) > 0 {
		d.Note(strings.Join(notes, "; ") + ".")
	}
	if len(k.Keys) > 0 {
		rows := [][]string{}
		for _, key := range k.Keys {
			algorithm := certinfo.KeyText(key.Algorithm, int(key.Bits), key.Curve)
			if key.Algorithm == "RSA" && key.Bits == 0 {
				algorithm += " (size not shown by the kernel)"
			}
			judged := v.Of(signingreport.PartKernelKey, signingreport.KernelKeyItem(key.Keyring, key.Name, certinfo.KeyText(key.Algorithm, int(key.Bits), key.Curve)))
			rows = append(rows, []string{key.Keyring, key.Name, algorithm, signingVerdict(d, judged)})
		}
		d.NamedTable(2, []string{"KEYRING", "NAME", "KEY", d.VerdictColumn()}, rows)
	}
}

// signingVerdict is a signing key's classification. Like a root's, the
// reason is shown only when it needs attention: every sound key has the same
// long reason (the publisher must move).
func signingVerdict(d subject.Drawing, v judgement.Verdict) string {
	if v.Classification == "" {
		return ""
	}
	return d.RootVerdict(v)
}

// formatDate writes a date as the reports do: 2026-12-13.
func formatDate(t time.Time) string {
	return t.UTC().Format("2006-01-02")
}

// commonNameOf is the CN of a distinguished name, or the whole name if it
// has none.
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

// shortFingerprint is the last 16 hexadecimal digits of an OpenPGP
// fingerprint (the "long key ID" gpg shows), or the whole of a shorter one.
func shortFingerprint(fingerprint string) string {
	if len(fingerprint) == 40 { // OpenPGP version 4
		return fingerprint[24:]
	}
	if len(fingerprint) == 64 && strings.ToUpper(fingerprint) == fingerprint { // OpenPGP version 6: the first 16
		return fingerprint[:16]
	}
	if len(fingerprint) > 16 { // pkg's SHA-256 fingerprint
		return fingerprint[:16] + "…"
	}
	return fingerprint
}

// trustedByText says where a key was found, and for which repositories.
func trustedByText(sources []signingreport.KeySource) string {
	parts := []string{}
	for _, s := range sources {
		part := s.File
		switch {
		case s.AllRepositories && len(s.Repositories) == 0:
			part += " (global; no repository uses it)"
		case s.AllRepositories:
			part += " (global: " + strings.Join(s.Repositories, ", ") + ")"
		case len(s.Repositories) > 0:
			part += " (" + strings.Join(s.Repositories, ", ") + ")"
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, "; ")
}

// AddToCBOM adds each key as a public key, and says on the machine where
// each was found (clavesight:software-signing-key, clavesight:secure-boot,
// clavesight:secure-boot-key, clavesight:kernel-module-signing and
// clavesight:kernel-key).
func (Subject) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	addSigningKeys(report.SigningKeys, b)
	addSecureBoot(report.SecureBoot, b)
	addKernelKeys(report.KernelKeys, b)
}

// addSigningKeys adds the keys the package managers trust to sign packages,
// each as a public key. A FreeBSD pkg key, of which only a fingerprint is
// kept, is a property only.
func addSigningKeys(keys []signingreport.Key, b subject.CBOM) {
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
			ref := b.AddPublicKey(subject.KeyComponent{
				Ref:  "signing-key:" + k.Manager + ":" + id,
				Name: name, ID: k.Fingerprint,
				Algorithm: k.Algorithm, Bits: int(k.Bits), Curve: k.Curve, Expires: k.Expires,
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
		b.AddMachineProperty(subject.Property{Name: "clavesight:software-signing-key", Value: text})
	}
}

var _ subject.Referring = Subject{}

// MachineRefs says that a machine depends on the keys it trusts, which many
// machines share (subject.Referring).
func (Subject) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: "signing-key:"}, {Prefix: "secure-boot-key:"}, {Prefix: "kernel-key:"}}
}

// addSecureBoot adds Secure Boot's state and its certificates and bare keys,
// each said on the machine with the list it is in.
func addSecureBoot(s *signingreport.SecureBoot, b subject.CBOM) {
	if s == nil {
		return
	}
	state := s.State
	if s.Note != "" {
		state += " (" + s.Note + ")"
	}
	if s.RefusedHashes > 0 || s.RefusedCertificates > 0 {
		state += fmt.Sprintf("; refused (dbx): %d hashes, %d certificates", s.RefusedHashes, s.RefusedCertificates)
	}
	b.AddMachineProperty(subject.Property{Name: "clavesight:secure-boot", Value: state})
	for _, k := range s.Keys {
		text := ""
		switch {
		case k.NotRead != "":
			text = k.Variable + ": not read: " + k.NotRead
		case k.Kind == "RSA-2048":
			bits := 0
			if k.PublicKey != nil {
				bits = int(k.PublicKey.Bits)
			}
			ref := b.AddPublicKey(subject.KeyComponent{
				Ref: "secure-boot-key:" + k.SHA256Fingerprint, Name: "Secure Boot " + k.Variable + " RSA key",
				ID: k.SHA256Fingerprint, Algorithm: "RSA", Bits: bits,
			})
			text = ref + " in " + k.Variable
		default:
			key := certinfo.PublicKeyReport{}
			if k.PublicKey != nil {
				key = *k.PublicKey
			}
			ref := b.AddCertificate(subject.CertificateComponent{
				Subject: k.Subject, Issuer: k.Issuer,
				NotBefore: k.NotBefore, NotAfter: k.NotAfter,
				SerialNumber: k.SerialNumber, Key: key,
				SignatureAlgorithm: k.SignatureAlgorithm, Fingerprint: k.SHA256Fingerprint,
			})
			text = ref + " in " + k.Variable
			if k.PastNotAfter {
				text += "; past its end date (firmware does not check)"
			}
		}
		if k.Owner != "" {
			text += "; owner " + k.Owner
		}
		b.AddMachineProperty(subject.Property{Name: "clavesight:secure-boot-key", Value: text})
	}
}

// addKernelKeys adds how Linux checks its modules and the keys in its
// keyrings, each as a public key, said on the machine with its keyring. The
// kernel does not show their sizes.
func addKernelKeys(k *signingreport.KernelKeys, b subject.CBOM) {
	if k == nil {
		return
	}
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
	b.AddMachineProperty(subject.Property{Name: "clavesight:kernel-module-signing", Value: text})
	for _, key := range k.Keys {
		ref := b.AddPublicKey(subject.KeyComponent{
			Ref: "kernel-key:" + key.Keyring + ":" + key.KeyID, Name: key.Name, ID: key.KeyID,
			Algorithm: key.Algorithm, Bits: int(key.Bits), Curve: key.Curve,
		})
		b.AddMachineProperty(subject.Property{Name: "clavesight:kernel-key", Value: ref + " in " + key.Keyring})
	}
}
