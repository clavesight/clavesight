package java

// The Java installations as a finder (see package subject, Finder): Java has
// its own TLS code and its own list of trusted CAs, so each installation is
// an item of its own, found in the usual places (JAVA_HOME, the Java
// folders, the registry) and by the disk search (a folder whose bin holds
// "java"). This file is what the scan, the policy and the reports ask of it:
// reading is in find.go and the other files of the package.

import (
	"io/fs"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/subject"
)

// InstallationsName is the finder's name.
const InstallationsName = "java"

// InstallationFinder finds the Java installations. It holds nothing.
type InstallationFinder struct{}

var (
	_ subject.Finder     = InstallationFinder{}
	_ subject.Collecting = InstallationFinder{}
	_ subject.Searcher   = InstallationFinder{}
	_ subject.Owning     = InstallationFinder{}
	_ subject.Stacked    = InstallationFinder{}
	_ subject.Tabled     = InstallationFinder{}
	_ subject.Providing  = InstallationFinder{}
	_ subject.Folders    = InstallationFinder{}
	_ subject.Drawn      = InstallationFinder{}
	_ subject.Placed     = InstallationFinder{}
)

var _ subject.Referring = InstallationFinder{}

// MachineRefs says a machine depends on these components (subject.Referring).
func (InstallationFinder) MachineRefs() []subject.MachineRef {
	return []subject.MachineRef{{Prefix: "java:", PerMachine: true}}
}

func (InstallationFinder) Name() string { return InstallationsName }

// Present says whether any installation was found.
func (InstallationFinder) Present(report *hostreport.Report) bool { return len(report.Java) > 0 }

// Wants says no: an installation is found by its folder (Search), not by a
// file the finders are offered.
func (InstallationFinder) Wants(string, fs.DirEntry) bool { return false }

// Recognise is never asked (Wants says no).
func (InstallationFinder) Recognise(*hostreport.Report, string, string, subject.Found) bool {
	return false
}

// Files are none: an installation is a folder (see Folders).
func (InstallationFinder) Files(*hostreport.Report) []string { return nil }

// Folders are the installations' folders: any file in one that a running
// program uses is the installation's use, and a container's folder can be
// the whole installation.
func (InstallationFinder) Folders(report *hostreport.Report) []string {
	folders := []string{}
	for _, j := range report.Java {
		folders = append(folders, j.Path)
	}
	return folders
}

// Collect finds the installations in the usual places and reads their
// settings. The machine's FIPS mode is known by now.
func (InstallationFinder) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	found, problems := Find(root, report.FIPSMode.IsYes())
	report.Problems = append(report.Problems, problems...)
	for _, f := range found {
		if f.Version == "" {
			report.Problems = append(report.Problems, "could not read the version of the Java at "+f.Path)
		}
		report.Java = append(report.Java, ToReport(f))
	}
}

// ToReport turns an installation into the report's form.
func ToReport(f Installation) javareport.Installation {
	return javareport.Installation{
		Path: f.Path, Version: f.Version, Vendor: f.Vendor, ImageType: f.ImageType,
		FoundBy: f.FoundBy, VersionFrom: f.VersionFrom,
		HybridGroupInFiles: f.HybridGroup, HybridGroupByDefault: f.HybridByDefault, NSSFIPSOnly: f.NSSFIPSOnly,
		FollowsCryptoPolicy: f.FollowsCryptoPolicy, CryptoPolicyHow: f.CryptoPolicyHow,
		SettingsFiles: f.SettingsFiles, Providers: f.Providers, ProvidersNote: f.ProvidersNote,
		TLSDisabledAlgorithms: f.TLSDisabledAlgorithms, CertPathDisabledAlgorithms: f.CertPathDisabledAlgorithms,
		Running: []javareport.Run{},
	}
}

// Search reads each Java installation the disk search passes (a folder whose
// "bin" holds a "java"), unless it is listed already.
func (InstallationFinder) Search(report *hostreport.Report, root string, _ subject.Found) subject.Search {
	s := &search{report: report, root: root, fipsOn: report.FIPSMode.IsYes(),
		seen: map[string]bool{}, names: containers.Read(root)}
	for _, j := range report.Java {
		s.seen[j.Path] = true
	}
	return s
}

// search is the installations' part of one disk search.
type search struct {
	report *hostreport.Report
	root   string
	fipsOn bool
	seen   map[string]bool // installations listed already, by path
	names  *containers.Names
}

// ByName reads the installation whose "bin" folder holds this "java". It
// never stops the other checks.
func (s *search) ByName(path, _ string, entry fs.DirEntry) subject.Outcome {
	folder := filepath.Dir(path)
	if name := entry.Name(); (name == "java" || name == "java.exe") && filepath.Base(folder) == "bin" {
		s.readHome(folder)
	}
	return subject.Continue
}

// Inspect has nothing to do.
func (*search) Inspect(string, string, fs.DirEntry) {}

// Finish has nothing to do.
func (*search) Finish() {}

// readHome reads the Java installation whose "bin" folder holds a "java".
func (s *search) readHome(binFolder string) {
	home := filepath.Dir(binFolder)
	locate := s.inContainer(home)
	installation, found, problem := ReadHome(s.root, home, s.fipsOn, locate)
	if locate != nil {
		// Show where each settings file really is, so the
		// container's /etc is not mistaken for this machine's.
		for i, file := range installation.SettingsFiles {
			if relative, err := filepath.Rel(s.root, locate(file)); err == nil {
				installation.SettingsFiles[i] = filepath.Join("/", relative)
			}
		}
	}
	if problem != "" {
		s.report.Problems = append(s.report.Problems, problem)
	}
	if found && !s.seen[installation.Path] {
		s.seen[installation.Path] = true
		s.report.Java = append(s.report.Java, ToReport(installation))
	}
}

// inContainer gives how to read files for something at path inside a
// container, or nil if it is not in one.
func (s *search) inContainer(path string) func(string) string {
	if view := s.names.View(s.root, path); view != nil {
		return view.Locate
	}
	return nil
}

// FindOwners asks the package manager which package each installation came
// from (by its version file, or else its first settings file), and gives the
// names of the packages that own one. One no package owns is marked, for the
// report's PATH column.
func (InstallationFinder) FindOwners(report *hostreport.Report, lookup subject.OwnerLookup) []string {
	names := []string{}
	for i := range report.Java {
		j := &report.Java[i]
		file := j.VersionFrom
		if file == "" && len(j.SettingsFiles) > 0 {
			file = j.SettingsFiles[0]
		}
		if file == "" || containers.Top(file) != "" {
			continue
		}
		owner, found, err := lookup.Owner(file)
		if err != nil {
			report.Problems = append(report.Problems, err.Error())
			continue
		}
		if !found {
			j.NotFromPackage = true // shown in the report's PATH column
			continue
		}
		j.Package = owner.Package
		names = append(names, owner.Name)
	}
	return names
}

// Rows is what the Java installations add to the software tables.
func (f InstallationFinder) Rows(report *hostreport.Report, v *judgement.Report, d subject.Drawing) subject.TableRows {
	return subject.TableRows{
		Compliance:     f.compliance(report, v, d),
		Findings:       f.findingsShown(report),
		NotFromPackage: f.notFromPackage(report),
		Extra:          f.extraRows(report),
	}
}

// notFromPackage gives the paths of the installations no package owns.
func (InstallationFinder) notFromPackage(report *hostreport.Report) []string {
	paths := []string{}
	for _, j := range report.Java {
		if j.NotFromPackage {
			paths = append(paths, j.Path)
		}
	}
	return paths
}

// Judge classifies each installation: the version, and every weakness its
// settings do not fully refuse.
func (InstallationFinder) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	for i := range report.Java {
		j := &report.Java[i]
		where := javareport.InstallationItem(*j)
		if len(j.Primitives) > 0 {
			verdict := c.Classify(subject.ProtocolHost, "Java", j.Primitives)
			f.Judge(javareport.PartJava, j.Path, verdict)
			f.NoteItem(where, verdict)
		}
		for k := range j.Checks {
			check := &j.Checks[k]
			if check.Status == "disabled" {
				continue
			}
			verdict := c.Classify(subject.ProtocolHost, check.Name, check.Primitives)
			f.Judge(javareport.PartJavaCheck, settingreport.CheckItem(j.Path, check.Name), verdict)
			what := "allows " + check.Name
			if check.Detail != "" {
				what += " (" + check.Detail + ")"
			}
			f.NoteAbout(where, what, verdict)
		}
	}
}

// Stacks gives a part for each installation: whether its TLS offers the
// post-quantum key exchange.
func (InstallationFinder) Stacks(report *hostreport.Report) []subject.StackPart {
	parts := []subject.StackPart{}
	for _, j := range report.Java {
		part := hostreport.SoftwarePart(hostreport.AnswerTLS, javareport.NameJava, j.Version)
		part.Path = j.Path
		switch {
		case slices.Contains(j.Capabilities, catalogue.JavaTLSMLKEM):
			part.Ready("TLS offers X25519MLKEM768")
		case slices.Contains(j.Capabilities, catalogue.JavaTLSMLKEMBackport):
			part.NotKnown("X25519MLKEM768 backported into this Java; whether it is on by default is not known")
		case j.CapabilitiesNote != "":
			if j.MLKEMSwitchedOff { // in the files, or as a program is run
				part.NotReadyBySettings(j.CapabilitiesNote)
			} else {
				part.NotReady(j.CapabilitiesNote)
			}
		case j.Version == "":
			part.NotKnown("neither this Java's version nor its TLS code could be read")
		default:
			part.NotReady("no X25519MLKEM768 before Java 27 (going by the version: the Java's files could not be searched)")
		}
		parts = append(parts, subject.StackPart{PQPart: part, File: j.Path, Folder: true})
	}
	return subject.OfKind(hostreport.KindRuntime, parts)
}

// compliance gives each installation's COMPLIANCE cell, the same in TLS AND SSH
// SOFTWARE and in JAVA: its verdict, and the weaknesses its settings still
// allow that the policy refuses.
func (InstallationFinder) compliance(report *hostreport.Report, v *judgement.Report, d subject.Drawing) map[string]string {
	cells := map[string]string{}
	for _, j := range report.Java {
		cells[j.Path] = policyCell(j, v, d)
	}
	return cells
}

// policyCell is an installation's COMPLIANCE cell.
func policyCell(j javareport.Installation, v *judgement.Report, d subject.Drawing) string {
	also := []string{}
	for _, check := range j.Checks {
		if check.Status != "disabled" && v.Of(javareport.PartJavaCheck, settingreport.CheckItem(j.Path, check.Name)).Classification == judgement.NonCompliant {
			also = append(also, check.Name)
		}
	}
	verdict := v.Of(javareport.PartJava, j.Path)
	if verdict.Classification == "" {
		return d.NotAssessed("")
	}
	return d.PolicyColumn(verdict, also)
}

// findingsShown are the installations' findings, which the table shows in its
// rows (when the report has readiness answers, which the rows come from).
func (InstallationFinder) findingsShown(report *hostreport.Report) []string {
	items := []string{}
	if report.PQReadiness != nil {
		for _, j := range report.Java {
			items = append(items, javareport.InstallationItem(j))
		}
	}
	return items
}

// Provides says which installations can negotiate the post-quantum TLS key
// exchange.
func (InstallationFinder) Provides(report *hostreport.Report, b subject.CBOM) {
	for _, j := range report.Java {
		if slices.Contains(j.Capabilities, catalogue.JavaTLSMLKEM) {
			b.ProvidesPostQuantumTLS(componentRef(j))
		}
	}
}

// componentRef is an installation's reference in the CBOM.
func componentRef(j javareport.Installation) string {
	refVersion := j.Version
	if j.Package != nil {
		refVersion = j.Package.Version
	}
	if refVersion == "" {
		refVersion = "unknown"
	}
	return "java:" + j.Path + "@" + refVersion
}

// AddToCBOM adds a component for each installation.
func (InstallationFinder) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	for _, j := range report.Java {
		properties := []subject.Property{
			{Name: "clavesight:path", Value: j.Path},
			{Name: "clavesight:found-by", Value: j.FoundBy},
			{Name: "clavesight:image-type", Value: j.ImageType},
			{Name: "clavesight:follows-crypto-policy", Value: policyWord(j.FollowsCryptoPolicy)},
		}
		purl := ""
		if j.Package != nil {
			purl = j.Package.PURL
			properties = append(properties, subject.Property{Name: "clavesight:package", Value: j.Package.Name + " " + j.Package.Version})
		}
		if j.CryptoPolicyHow != "" {
			properties = append(properties, subject.Property{Name: "clavesight:crypto-policy-how", Value: j.CryptoPolicyHow})
		}
		if j.TrustStore != "" { // its list of trusted CAs, as named in the host's clavesight:trust-store properties
			properties = append(properties, subject.Property{Name: "clavesight:trust-store", Value: j.TrustStore})
		}
		for _, capability := range j.Capabilities {
			properties = append(properties, subject.Property{Name: "clavesight:capability", Value: capability})
		}
		if j.CapabilitiesNote != "" {
			properties = append(properties, subject.Property{Name: "clavesight:capabilities-note", Value: j.CapabilitiesNote})
		}
		if len(j.Primitives) > 0 {
			properties = append(properties, subject.Property{Name: "clavesight:primitives", Value: strings.Join(j.Primitives, ", ")})
		}
		for _, file := range j.SettingsFiles {
			properties = append(properties, subject.Property{Name: "clavesight:settings-file", Value: file})
		}
		for i, provider := range j.Providers {
			properties = append(properties, subject.Property{Name: "clavesight:security-provider", Value: strconv.Itoa(i+1) + ". " + provider})
		}
		properties = append(properties,
			subject.Property{Name: "clavesight:tls-disabled-algorithms", Value: strings.Join(j.TLSDisabledAlgorithms, ", ")},
			subject.Property{Name: "clavesight:certpath-disabled-algorithms", Value: strings.Join(j.CertPathDisabledAlgorithms, ", ")})
		for _, check := range j.Checks {
			text := check.Name + ": " + check.Status
			if check.Detail != "" {
				text += " (" + check.Detail + ")"
			}
			properties = append(properties, subject.Property{Name: "clavesight:check", Value: text})
		}
		for _, setting := range j.RunningSettings {
			properties = append(properties, subject.Property{Name: "clavesight:running-setting", Value: setting})
		}
		b.AddApplication(subject.ApplicationComponent{
			Ref: componentRef(j), Name: strings.TrimSpace("Java " + j.ImageType), Version: j.Version,
			PURL: purl, Description: j.Vendor, Framework: true, Properties: properties,
		})
	}
}

// Place says the section comes last, before the findings no section showed
// (see subject.Placed).
func (InstallationFinder) Place() subject.Place { return subject.PlaceFinal }

// Draw describes the installations in one table, one row each: what it is,
// whether it can use post-quantum key exchange, the policy's verdict (with
// the weaknesses its settings still allow that the policy refuses, as in
// TLS AND SSH SOFTWARE), its trust store and security providers. Java gets
// a section of its own because it has its own TLS code and its own trust
// store, whatever the system's libraries do.
//
// The table of known weaknesses (SSL 3.0, RSA key exchange and so on, and
// whether each installation's settings refuse it) is in the JSON report
// only: it is not about post-quantum readiness, and only Java had one (the
// user's choice, 2026-12-11). The weaknesses the policy refuses are named
// in the COMPLIANCE column.
func (InstallationFinder) Draw(report *hostreport.Report, v *judgement.Report, readiness *hostreport.PQReadiness, d subject.Drawing) {
	d.Heading("JAVA")
	d.Explain("Java has its own TLS code and its own list of trusted root certificate authorities, so each installation is assessed on its own. " +
		"A Java program follows the installation it runs on. The TLS section lists each installation's post-quantum answer as well.")
	if len(report.Java) == 0 {
		d.Note("(none found)")
		return
	}

	// Each installation's post-quantum answer, as in TLS AND SSH SOFTWARE.
	answers := map[string]string{}
	plain := map[string]string{} // the answer alone ("yes"), for sorting
	if readiness != nil {
		for _, part := range readiness.Parts {
			if part.Protocol == hostreport.AnswerTLS {
				answers[part.Path] = withNote(d.AnswerText(part.PostQuantum), part.Why)
				plain[part.Path] = part.PostQuantum
			}
		}
	}

	// Best first, as every table: by the post-quantum answer, then the
	// policy's verdict, then the newest version (the user's choice,
	// 2026-12-11: they were in the order found). A copy is sorted, not the
	// report.
	installations := slices.Clone(report.Java)
	rank := func(j javareport.Installation) int {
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
		if pa, pb := classOrder(v.Of(javareport.PartJava, ja.Path).Classification), classOrder(v.Of(javareport.PartJava, jb.Path).Classification); pa != pb {
			return pa < pb
		}
		return newerVersion(ja.Version, jb.Version)
	})
	// FOLLOWS SYSTEM CRYPTO POLICY is about the machine's own crypto
	// policy (update-crypto-policies, on the Red Hat family), not
	// clavesight's: shown only where there is one, as elsewhere every
	// row would say "not applicable".
	systemPolicy := slices.ContainsFunc(installations, func(j javareport.Installation) bool {
		return j.FollowsCryptoPolicy != scalar.Unknown
	})

	header := []string{"JAVA", "POST-QUANTUM", d.VerdictColumn(), "PATH", "PACKAGE"}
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
		policyText := policyWord(j.FollowsCryptoPolicy)
		if j.CryptoPolicyHow != "" {
			policyText += ", through " + j.CryptoPolicyHow
		}
		providers := d.NoneIfEmpty(strings.Join(j.Providers, ", "))
		if j.ProvidersNote != "" {
			providers += " (" + j.ProvidersNote + ")"
		}
		trusted := "(none)"
		if j.TrustStore != "" {
			trusted = j.TrustStore
		}
		answer := answers[j.Path]
		if answer == "" {
			answer = d.AnswerText(hostreport.ReadyUnknown)
		}
		row := []string{version, answer, policyCell(j, v, d), j.Path, packageText}
		if systemPolicy {
			row = append(row, policyText)
		}
		rows = append(rows, append(row, trusted, providers))
	}
	d.HeadedTable(2, rows)
}

// answerOrder sorts the rows best first, as every report lists the best
// first (the user's choice, 2026-12-11).
var answerOrder = map[string]int{hostreport.ReadyYes: 0, hostreport.ReadyPartly: 1, hostreport.ReadyUnknown: 2, hostreport.ReadyNo: 3}

// classOrder sorts a verdict's classification best first: compliant,
// compliant but not preferred, non-compliant, not covered, then not judged.
func classOrder(classification string) int {
	for i, word := range []string{judgement.Compliant, judgement.NotPreferred, judgement.NonCompliant, judgement.NotCovered} {
		if classification == word {
			return i
		}
	}
	return 4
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

// policyWord is what a report says of whether a Java installation follows the
// machine's crypto policy. Unknown here means there is no such policy on the
// machine, so there is nothing to follow.
func policyWord(follows scalar.Tri) string {
	switch follows {
	case scalar.Yes:
		return "yes"
	case scalar.No:
		return "no"
	}
	return "not applicable"
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (InstallationFinder) Section() subject.Section { return subject.SectionPlatforms }

// extraRows gives a row for each Java program that was running: a program
// has the answer of the Java installation it runs on, which is in the
// Runtimes table and already counts, so the program's row shows that answer
// and is not counted again (subject.ExtraRow). Programs that listen are in the
// Services table too.
func (f InstallationFinder) extraRows(report *hostreport.Report) []subject.ExtraRow {
	if report.Running == nil {
		return nil
	}
	answers := map[string]hostreport.PQPart{}
	for _, part := range f.Stacks(report) {
		part.ApplyTrust(report.Trust)
		answers[part.File] = part.PQPart
	}
	rows := []subject.ExtraRow{}
	for _, program := range report.Running.JavaPrograms {
		row := subject.ExtraRow{Kind: hostreport.KindProgram, Path: program.Path, Use: javaProgramUse(program)}
		if installation, found := answers[program.Installation]; found {
			row.Name = "Java program " + program.Name + " (on " + installation.What + ")"
			row.Ready = installation.PostQuantum
			row.Reason = "Runs on " + installation.What + ", so its post-quantum answer is that Java's (see Runtimes), and is not counted again. " + nameSource(program)
		} else {
			row.Name = "Java program " + program.Name
			row.Ready = hostreport.ReadyUnknown
			row.Reason = "The Java installation it runs on was not found, so its answer is not known. " + nameSource(program)
		}
		if row.Path == "" {
			row.Path = program.Installation
		}
		rows = append(rows, row)
	}
	return rows
}

// javaProgramUse is the IN USE BY cell of a Java program: that it was
// running, and the ports it listens on.
func javaProgramUse(program javareport.Program) string {
	use := "Running"
	if len(program.Ports) > 0 {
		ports := []string{}
		for _, port := range program.Ports {
			ports = append(ports, strconv.Itoa(port))
		}
		use += ", listening on " + strings.Join(ports, ", ")
	}
	return use
}

// nameSource says where a program's name came from, so that a reader can
// judge it.
func nameSource(program javareport.Program) string {
	switch program.NameFrom {
	case "known server":
		return "Clavesight recognises it as " + program.Name + " from how it was started."
	case "jar manifest":
		return "The name is from the manifest of its jar."
	case "jar file name":
		return "The name is from the file name of its jar."
	case "main class":
		return "The name is the class it starts from."
	}
	return ""
}
