package output

// This file writes the text form of a host report: a scan of the machine
// clavesight ran on ("clavesight host"). It uses the same layout helpers
// as the server reports in text.go.

import (
	"fmt"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/judge/certinfo"
)

// WriteHostText writes one host report as plain text.
func WriteHostText(w io.Writer, report *hostreport.Report) error {
	return writeHost(w, report, &document{})
}

// WriteHostMarkdown writes one host report as Markdown.
func WriteHostMarkdown(w io.Writer, report *hostreport.Report) error {
	// The host report is long, so it starts with a table of contents.
	return writeHost(w, report, &document{markdown: true, contents: true, contentsAt: -1})
}

// WriteHostHTML writes one host report as a web page.
func WriteHostHTML(w io.Writer, report *hostreport.Report) error {
	// The host report is long, so its page starts with a table of
	// contents.
	return writeHost(w, report, &document{html: true, contents: true, contentsAt: -1})
}

// writeHost writes one host report into text, which says whether it is to
// be plain text, Markdown or a web page.
func writeHost(w io.Writer, report *hostreport.Report, doc *document) error {
	text := *doc
	m := report.Machine

	title(&text, "CLAVESIGHT HOST REPORT")
	operatingSystem := m.OSName
	if m.OSID != "" {
		operatingSystem += " (" + m.OSID + ")"
	}
	machineID := m.MachineID
	if machineID != "" && m.MachineIDSource != "" {
		machineID += " (from " + m.MachineIDSource + ")"
	}
	packageManager := report.PackageManager
	if packageManager == "" {
		packageManager = "(none)"
	}
	rows := [][]string{{"Machine:", m.HostName}}
	if machineID != "" {
		rows = append(rows, []string{"Machine ID:", machineID})
	}
	rows = append(rows,
		[]string{"System:", operatingSystem},
		[]string{"Architecture:", m.Architecture},
		[]string{"Addresses:", noneIfEmpty(addressText(m))},
		[]string{"Administrator:", m.Administrator},
		[]string{"FIPS mode:", report.FIPSMode},
		[]string{"Packages from:", packageManager},
	)
	if chip := report.TPM; chip != nil {
		value := strings.TrimPrefix(chip.String(), "TPM ")
		if chip.Note != "" {
			value += " (" + chip.Note + ")"
		}
		rows = append(rows, []string{"TPM:", value})
	}
	// Scanned and Policy end the details table, as in every report.
	rows = append(rows,
		[]string{"Scanned:", fmt.Sprintf("%s, took %.1f seconds", report.ScanStarted.UTC().Format("2006-01-02 15:04:05 MST"), report.ScanDurationSeconds)},
		[]string{"Policy:", policyText(orNotJudged(report.Verdicts).Policy)},
	)
	table(&text, 0, rows)

	// The two summary lines, as in every report; the TLS and SSH readiness
	// answers are in the brackets of the first.
	summaryLines(&text, summariseHost(report.PQReadiness))
	// For a machine only: what the disk search covered, so the reader knows
	// what the rest of the report covers before reading it.
	writeDiskSearch(&text, report.DiskSearch)

	others := writeCryptographyFound(&text, report)
	drawHosts(&text, report, subject.PlaceEarly)
	drawHosts(&text, report, subject.PlaceUsual)
	writeOpenSSLConfigs(&text, report.OpenSSLConfigs)
	drawHosts(&text, report, subject.PlaceAfterConfigs)
	writeCertificates(&text, report.Certificates, report.Verdicts)
	writeCertificateFiles(&text, report)
	writeStoreCertificates(&text, report)
	writeKeyFiles(&text, report.KeyFiles, report.Verdicts)
	drawHosts(&text, report, subject.PlaceLate)
	writeJava(&text, report.Java, report.PQReadiness, report.Verdicts)
	writeOtherFindings(&text, report)
	writeOtherLibraries(&text, others)
	writeList(&text, "NOTES", "", readableNotes(notesWith(report.Notes, report.Verdicts)))
	writeList(&text, "PROBLEMS", "What the scan could not do, so the report may be incomplete there.", report.Problems)

	return writeOut(w, &text)
}

// drawHosts draws the sections of the subjects that belong in one place.
// Most are drawn after the SSH clients; some keep the place they always had
// among the sections that are not subjects yet (subject.Placed).
func drawHosts(text *document, report *hostreport.Report, place subject.Place) {
	for _, s := range list.Hosts() {
		if subject.PlaceOf(s) == place && s.Present(report) {
			s.Draw(report, orNotJudged(report.Verdicts), report.PQReadiness, drawing{text})
		}
	}
}

// writeOtherFindings lists the non-compliant findings that no other
// section shows with its verdict. Almost every finding is beside what it
// judges (a row's COMPLIANCE column, a host key, a root, a certificate), and
// listing them again here only repeated them (the user's choice,
// 2026-12-11), so the section is written only when something is left: a
// kind of finding added later, until its section shows it. The full list
// is in the JSON report and the readiness report made with -from.
// NOT COVERED BY POLICY follows in the same way.
func writeOtherFindings(text *document, report *hostreport.Report) {
	other := func(lines []string) []string {
		kept := []string{}
		for _, line := range tableFindings(report, lines) {
			if !shownInItsSection(line) {
				kept = append(kept, line)
			}
		}
		return kept
	}
	verdicts := orNotJudged(report.Verdicts)
	writeList(text, "OTHER NON-COMPLIANT FINDINGS", "Non-compliant items not shown in the sections above.", other(verdicts.NonCompliant))
	writeList(text, "NOT COVERED BY POLICY", "Items the policy has no rule for, so they are neither compliant nor non-compliant.", other(verdicts.NotCovered))
}

// shownInItsSection says whether a finding is shown, with its verdict, in
// the section about it: the SSH settings, host keys and certificate
// authority keys, the trust stores' roots, the machine's certificates, the
// certificate and key files, the software-signing keys, the disks, the crypto policy and SChannel. The beginnings are those the
// policy step writes (policy/host.go).
func shownInItsSection(finding string) bool {
	for _, start := range []string{"SSH server host key ", "SSH host certificate ", "SSH user certificate authority key in ",
		"SSH host certificate authority key in ", "SSH authorized keys of ", "Trusted root CA ", "Machine certificate ", "Certificate file ", "Certificate in Windows store ", "Private key file ", "Package signing key (", "Secure Boot ", "Kernel key in ", "Kernel module signatures", "Disk encryption: ", "Disk unlock: ",
		"Crypto policy ", "SChannel"} {
		if strings.HasPrefix(finding, start) {
			return true
		}
	}
	for _, part := range []string{" allows SSH server key exchange: ", " allows SSH server host key algorithm: ", " allows SSH client key exchange: "} {
		if strings.Contains(finding, part) {
			return true
		}
	}
	return false
}

// writeOpenSSLConfigs describes each openssl.cnf.
func writeOpenSSLConfigs(text *document, configs []hostreport.OpenSSLConfig) {
	if len(configs) == 0 {
		return
	}
	heading(text, "OPENSSL CONFIGURATION")
	explain(text, "The settings file OpenSSL reads, which can change what the programs using OpenSSL offer.")
	for _, config := range configs {
		subheading(text, config.Path)
		usesPolicy := "no"
		if config.UsesCryptoPolicy {
			usesPolicy = "yes"
		}
		rows := [][]string{
			{"Used by:", strings.Join(config.Libraries, ", ")},
			{"Uses the crypto policy:", usesPolicy},
			{"Providers switched on:", noneIfEmpty(strings.Join(config.Providers, ", "))},
		}
		if len(config.AutomaticProviders) > 0 {
			rows = append(rows, []string{"Loaded automatically:", strings.Join(config.AutomaticProviders, ", ") +
				" (the system is in FIPS mode, and this OpenSSL then loads them itself and uses only the fips provider's algorithms)"})
		}
		rows = append(rows,
			[]string{"Includes:", noneIfEmpty(strings.Join(config.Includes, ", "))},
			[]string{"Own TLS settings:", noneIfEmpty(strings.Join(config.Settings, "; "))})
		table(text, 4, rows)
	}
}

// writeJava describes the Java installations in one table, one row each:
// what it is, whether it can use post-quantum key exchange, the policy's
// verdict (with the weaknesses its settings still allow that the policy
// refuses, as in TLS AND SSH SOFTWARE), its trust store and security
// providers. Java gets a section of its own because it has its own TLS code
// and its own trust store, whatever the system's libraries do.
//
// The table of known weaknesses (SSL 3.0, RSA key exchange and so on, and
// whether each installation's settings refuse it) is in the JSON report
// only: it is not about post-quantum readiness, and only Java had one (the
// user's choice, 2026-12-11). The weaknesses the policy refuses are named
// in the COMPLIANCE column.
func writeJava(text *document, installations []hostreport.Java, readiness *hostreport.PQReadiness, v *judgement.Report) {
	heading(text, "JAVA")
	explain(text, "Java has its own TLS code and its own list of trusted root certificate authorities, so each installation is assessed on its own.")
	if len(installations) == 0 {
		note(text, "(none found)")
		return
	}

	// Each installation's post-quantum answer, as in TLS AND SSH SOFTWARE.
	answers := map[string]string{}
	plain := map[string]string{} // the answer alone ("yes"), for sorting
	if readiness != nil {
		for _, part := range readiness.Parts {
			if part.Protocol == "TLS" {
				answers[part.Path] = withNote(answerText(part.PostQuantum), part.Why)
				plain[part.Path] = part.PostQuantum
			}
		}
	}

	// Best first, as every table: by the post-quantum answer, then the
	// policy's verdict, then the newest version (the user's choice,
	// 2026-12-11: they were in the order found). The weakness table's
	// columns follow the same order. A copy is sorted, not the report.
	installations = slices.Clone(installations)
	rank := func(j hostreport.Java) int {
		if order, known := answerOrder[plain[j.Path]]; known {
			return order
		}
		return answerOrder[hostreport.ReadyUnknown]
	}
	sort.SliceStable(installations, func(a, b int) bool {
		ja, jb := installations[a], installations[b]
		if rank(ja) != rank(jb) {
			return rank(ja) < rank(jb)
		}
		if pa, pb := policyOrder(v.Of(hostreport.PartJava, ja.Path).Classification), policyOrder(v.Of(hostreport.PartJava, jb.Path).Classification); pa != pb {
			return pa < pb
		}
		return newerVersion(ja.Version, jb.Version)
	})
	// FOLLOWS SYSTEM CRYPTO POLICY is about the machine's own crypto
	// policy (update-crypto-policies, on the Red Hat family), not
	// clavesight's: shown only where there is one, as elsewhere every
	// row would say "not applicable".
	systemPolicy := slices.ContainsFunc(installations, func(j hostreport.Java) bool {
		return j.FollowsCryptoPolicy != "" && j.FollowsCryptoPolicy != "not applicable"
	})

	header := []string{"JAVA", "POST-QUANTUM", verdictColumn, "PATH", "PACKAGE"}
	if systemPolicy {
		header = append(header, "FOLLOWS SYSTEM CRYPTO POLICY")
	}
	rows := [][]string{append(header, "TRUST STORE", "SECURITY PROVIDERS")}
	for _, j := range installations {
		version := strings.TrimSpace("Java " + j.Version)
		if about := strings.Join(nonEmpty(j.Vendor, j.ImageType), ", "); about != "" {
			version += " (" + about + ")"
		}
		packageText := "(none)"
		if j.Package != nil {
			packageText = j.Package.Name + " " + j.Package.Version
		}
		policyText := j.FollowsCryptoPolicy
		if j.CryptoPolicyHow != "" {
			policyText += ", through " + j.CryptoPolicyHow
		}
		providers := noneIfEmpty(strings.Join(j.Providers, ", "))
		if j.ProvidersNote != "" {
			providers += " (" + j.ProvidersNote + ")"
		}
		trusted := "(none)"
		if j.TrustStore != "" {
			trusted = j.TrustStore
		}
		answer := answers[j.Path]
		if answer == "" {
			answer = answerText(hostreport.ReadyUnknown)
		}
		row := []string{version, answer, javaPolicy(j, v), j.Path, packageText}
		if systemPolicy {
			row = append(row, policyText)
		}
		rows = append(rows, append(row, trusted, providers))
	}
	headedTable(text, 2, rows)
}

// newerVersion says whether version a is newer than b, comparing the
// numbers in turn ("27.0.1" is newer than "21.0.13.1", "1.8.0_481" than
// "1.8.0_471"). A version that cannot be read sorts last.
func newerVersion(a, b string) bool {
	numbers := func(v string) []int {
		result := []int{}
		for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r < '0' || r > '9' }) {
			n, _ := strconv.Atoi(part)
			result = append(result, n)
		}
		return result
	}
	na, nb := numbers(a), numbers(b)
	for i := 0; i < len(na) && i < len(nb); i++ {
		if na[i] != nb[i] {
			return na[i] > nb[i]
		}
	}
	return len(na) > len(nb)
}

// writeDiskSearch says what the disk search covered. It comes straight
// after the summary lines, before the findings (the user's choice): it
// tells the reader what the rest of the report covers. Reports saved
// without a disk search have none.
func writeDiskSearch(text *document, d *hostreport.DiskSearch) {
	if d == nil {
		return
	}
	heading(text, "DISK SEARCH")
	explain(text, "Where the scan looked for cryptography on this machine's disks.")
	notRead := fmt.Sprintf("%d folders, %d archives", d.FoldersNotRead, d.ArchivesNotRead)
	if len(d.NotReadExamples) > 0 {
		notRead += " (the JSON report names the first " + strconv.Itoa(len(d.NotReadExamples)) + " folders)"
	}
	table(text, 2, [][]string{
		{"Searched:", fmt.Sprintf("%s (%d folders, %d files, in %.1f seconds)", strings.Join(d.Started, ", "), d.Folders, d.Files, d.Seconds)},
		{"Ignored:", noneIfEmpty(strings.Join(d.Skipped, "; "))},
		{"Not readable:", notRead},
	})
}

// nonEmpty keeps the values that are not empty.
func nonEmpty(values ...string) []string {
	kept := []string{}
	for _, value := range values {
		if value != "" {
			kept = append(kept, value)
		}
	}
	return kept
}

// withNote adds a note in brackets after a value, if there is one.
func withNote(value, note string) string {
	if note == "" {
		return value
	}
	return value + " (" + note + ")"
}

// placeText is a part's path, with its container or image and any copies.
func placeText(part hostreport.PartGroup) string {
	text := part.Path + part.Copies()
	if part.In != "" {
		text = "[" + part.In + "] " + text
	}
	return text
}

// addressText lists the machine's addresses, marking those on networks
// inside the machine.
func addressText(m hostreport.Machine) string {
	list := []string{}
	for _, address := range m.Addresses {
		if slices.Contains(m.InternalAddresses, address) {
			address += " (inside this machine)"
		}
		list = append(list, address)
	}
	return strings.Join(list, ", ")
}

// writeCertificates lists the machine's own certificates: each with its
// key, signature, where its private key is and whether it is post-quantum.
func writeCertificates(text *document, certificates []hostreport.MachineCertificate, v *judgement.Report) {
	if len(certificates) == 0 {
		return
	}
	heading(text, "MACHINE CERTIFICATES")
	explain(text, "The certificates that identify this machine, such as those of its web, mail or remote desktop servers.")
	for _, c := range certificates {
		title := c.Subject
		if c.FriendlyName != "" {
			title += " (" + c.FriendlyName + ")"
		}
		subheading(text, title)
		rows := [][]string{
			{"Store:", c.Store + " (" + certificateOwner(c) + ")"},
			{"Issuer:", c.Issuer},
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
		rows = append(rows, []string{"Key:", keyText(key.Algorithm, key.Bits, key.Curve) + withVerdict(judged.Of(hostreport.PartMachineKey, c.SHA256Fingerprint))})
		if c.SelfSigned {
			rows = append(rows, []string{"Signature:", "self-signed"})
		} else {
			rows = append(rows, []string{"Signature:", certinfo.SignatureName(c.SignatureAlgorithm) + withVerdict(judged.Of(hostreport.PartMachineSignature, c.SHA256Fingerprint))})
		}
		for _, link := range c.Chain {
			what := "intermediate"
			if link.Root {
				what = "root"
			}
			// A root's key is judged under TRUST STORES, and its own
			// signature is not relied on; an intermediate's key and
			// signature are judged here.
			keyWords := keyText(link.PublicKey.Algorithm, link.PublicKey.Bits, link.PublicKey.Curve)
			signature := certinfo.SignatureName(link.SignatureAlgorithm)
			if !link.Root {
				keyWords += withVerdict(judged.Of(link.KeyPart(), link.SHA256Fingerprint))
				signature += withVerdict(judged.Of(hostreport.PartChainIntermediateSig, link.SHA256Fingerprint))
			}
			rows = append(rows, []string{"Issuer above:", link.Subject + " (" + what + ", key " + keyWords + ", signature " + signature + ")"})
		}
		if !c.ChainComplete && !c.SelfSigned {
			rows = append(rows, []string{"Chain:", "incomplete: the next issuer is not in this machine's stores"})
		}
		for _, s := range c.UsedBy {
			rows = append(rows, []string{"Used by:", s.Service + " (named in " + s.Config + ")" + serviceUseText(s)})
		}
		rows = append(rows, []string{"Private key:", c.KeyLocation + providerText(c.KeyProvider)})
		rows = append(rows, []string{"Post-quantum:", answerText(c.PostQuantum) + " (" + c.Why + ")"})
		table(text, 4, rows)
	}
}

// serviceUseText says whether a service was running: " - listening on 443,
// 80", " - running", " - not running", or nothing if that was not checked.
func serviceUseText(s hostreport.CertificateService) string {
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

// certificateOwner says whose a certificate is: the account, or the running
// container it is in.
func certificateOwner(c hostreport.MachineCertificate) string {
	if c.Container != "" {
		return "in " + c.Container
	}
	return c.Owner
}

// upperFirst gives a phrase a capital first letter, to start a sentence.
func upperFirst(words string) string {
	if words == "" {
		return words
	}
	return strings.ToUpper(words[:1]) + words[1:]
}
