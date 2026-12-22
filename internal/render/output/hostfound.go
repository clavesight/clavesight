package output

// This file writes the TLS AND SSH SOFTWARE section of a host report: one
// table of every library and program that makes TLS or SSH connections,
// whether it can use post-quantum key exchange, and whether it was in use.
// The other libraries found are a section of their own near the end
// (writeOtherLibraries). It replaces what used to be six sections (the readiness rows,
// what was in use, the libraries, Go programs, .NET programs and libraries
// inside Java archives), which listed the same things several times.
//
// The rows come from two places:
//
//   - the TLS and SSH stacks the readiness answers are made from
//     (hostreport.PQReadiness.Parts), with their answer and why;
//   - the libraries that are not counted in those answers (building
//     blocks such as Libgcrypt, copies used for something other than TLS,
//     libraries inside Java archives), with what they can do.
//
// The ones that can use post-quantum key exchange come first, then those
// not known, then those that cannot, as every report lists the best first.
// The full detail of each is in the JSON report.
//
// The COMPLIANCE column holds what the findings would otherwise say about each
// row (policyColumn), so the OTHER NON-COMPLIANT FINDINGS section leaves
// those items out (tableFindings), as it does everything another section
// shows with its verdict (shownInItsSection).

import (
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// answerOrder sorts the rows best first, as every report lists the best
// first (the user's choice, 2026-12-11).
var answerOrder = map[string]int{hostreport.ReadyYes: 0, hostreport.ReadyPartly: 1, hostreport.ReadyUnknown: 2, hostreport.ReadyNo: 3, noEffect: 4, sharesAnswer: 4}

// noEffect is the answer of a row that is not a part of the answer: a setting
// read and found to hold nothing back (subject.ExtraRow). It sorts last, so
// the rows that do something come first.
const noEffect = "no effect seen"

// sharesAnswer is the answer of a row that has another row's answer (a Java
// program has that of the Java it runs on): shown, but not counted again. It
// sorts with noEffect, after the rows that have an answer of their own.
const sharesAnswer = "shares another row's answer"

// policyOrder sorts a COMPLIANCE cell best first: recommended, acceptable,
// non-compliant, unclassified, then not assessed.
func policyOrder(cell string) int {
	cell = plainVerdicts(cell)
	for i, word := range []string{policy.Recommended, policy.Acceptable, policy.NonCompliant, policy.Unclassified} {
		if cell == word || strings.HasPrefix(cell, word+" ") || strings.HasPrefix(cell, word+";") {
			return i
		}
	}
	return 4
}

// softwareRow is one row of the software tables.
type softwareRow struct {
	answer string
	group  int // which table: an index into stackGroups
	cells  []string
	key    string // subject.RowKey: what the row is and its file
}

// software is the TLS and SSH software found, gathered once and written in
// two places: the TLS section and the SSH section.
type software struct {
	rows []softwareRow
	// others are the libraries not counted in the answers (NAME, WHAT IT IS,
	// COMPLIANCE, PATH), which writeOtherLibraries writes as a section of their
	// own near the end.
	others [][]string
	// wroteInUse is set once the note on the IN USE BY column is written,
	// at the top of the first section that has software. wroteNotes is set
	// once the libraries updated on disk (writeReplaced) and the container
	// images are written, which is after that section's tables.
	wroteInUse, wroteNotes bool
}

// gatherSoftware collects the rows of the software tables, best first.
func gatherSoftware(text *document, report *hostreport.Report) *software {

	// Files no package owns: installed by hand or by other software, so
	// not updated with the system. Said in the PATH column, with one line
	// under the table explaining it (once a note each).
	notFromPackage := map[string]bool{}
	for _, finder := range text.subjects.Finders { // the finders' files no package owns
		if unowned, ok := finder.(subject.Unowned); ok {
			for _, path := range unowned.NotFromPackage(report) {
				notFromPackage[path] = true
			}
		}
	}
	pathText := func(path string) string {
		if notFromPackage[path] {
			return path + notFromPackageMark
		}
		return path
	}

	// Each thing's verdict, found by its path, for the COMPLIANCE column.
	verdicts := map[string]string{}
	v := report.Verdicts
	for _, tabled := range tabledSubjects(text.subjects) { // Go programs, the OpenSSH server and client, ...
		for path, cell := range tabled.Cells(report, orNotJudged(v), drawing{text}) {
			verdicts[path] = cell
		}
	}
	classification := func(path string) string {
		if verdict := verdicts[path]; verdict != "" {
			return verdict
		}
		return notAssessed("")
	}

	rows := []softwareRow{}
	others := [][]string{} // the libraries not counted: NAME, WHAT IT IS, POLICY, PATH

	// The stacks counted in the TLS and SSH answers. The machine's own
	// certificates and the disks have their own sections.
	counted := map[string]bool{}
	if r := report.PQReadiness; r != nil {
		shown := []hostreport.PQPart{}
		for _, part := range r.Parts {
			counted[part.Path] = true
			if part.Protocol == hostreport.AnswerTLS || part.Protocol == hostreport.AnswerSSH {
				shown = append(shown, part)
			}
		}
		for _, part := range hostreport.GroupParts(shown) {
			rows = append(rows, softwareRow{part.PostQuantum, stackGroupOf(part.PQPart), []string{part.What, part.Protocol, answerText(part.PostQuantum), capitalReason(part.Why),
				classification(part.Path), usedByText(text, report, part.PQPart), placeText(text, part) + markIf(notFromPackage[part.Path])},
				subject.RowKey(part.What, part.Path)})
		}
	}

	// Rows that are not parts of the answer: settings read that hold nothing
	// back, and programs that have their runtime's answer. They are in their
	// kind's table, after the rows that do something.
	extras := []any{}
	for _, host := range text.subjects.Hosts {
		extras = append(extras, host)
	}
	for _, finder := range text.subjects.Finders {
		extras = append(extras, finder)
	}
	for _, source := range extras {
		if extra, ok := source.(subject.Extra); ok {
			for _, row := range extra.ExtraRows(report) {
				group := stackGroupOf(hostreport.PQPart{Protocol: hostreport.AnswerTLS, Kind: row.Kind})
				answer, shown, verdict := noEffect, noEffect, classification(row.Path)
				if row.Ready != "" {
					// The runtime's row has the verdict, and says it once.
					answer, shown, verdict = sharesAnswer, answerText(row.Ready), ""
				}
				rows = append(rows, softwareRow{answer, group, []string{row.Name, "TLS", shown, capitalReason(row.Reason),
					verdict, row.Use, pathText(row.Path)}, subject.RowKey(row.Name, row.Path)})
			}
		}
	}

	// What the policy finds in a row is said in its reason.
	for _, host := range text.subjects.Hosts {
		if policied, ok := host.(subject.Policied); ok {
			for key, reason := range policied.PolicyReasons(report, orNotJudged(v)) {
				for i := range rows {
					if rows[i].key == key {
						rows[i].cells[3] = addBeforeFix(rows[i].cells[3], reason)
					}
				}
			}
		}
	}

	// Libraries of a report saved before the readiness answers existed are
	// rows of the main table: nothing is known either way.
	for _, finder := range text.subjects.Finders {
		if unanswered, ok := finder.(subject.Unanswered); ok {
			for _, l := range unanswered.Unanswered(report) {
				rows = append(rows, softwareRow{hostreport.ReadyUnknown, len(stackGroups) - 1, []string{l.Name, "", answerText(hostreport.ReadyUnknown),
					"this report has no readiness answers", classification(l.Where), "", pathText(l.Where)}, ""})
			}
		}
	}
	for _, finder := range text.subjects.Finders { // the finders' libraries: those in Java archives
		if listed, ok := finder.(subject.Listed); ok {
			for _, other := range listed.Others(report, counted) {
				found := v.Of(other.Part, other.Item)
				verdict := policyColumn(found.Classification, found.Reason, nil)
				if verdict == "" {
					verdict = notAssessed("")
				}
				where := other.Where
				if other.NotFromPackage {
					where += notFromPackageMark
				}
				others = append(others, []string{other.Name, other.About, verdict, where})
			}
		}
	}

	// One table for each kind of software, each best first: by the answer,
	// then by the policy's verdict. A reader looks for one thing at a time
	// ("is SSH ready?"), and libraries, programs and settings answer for
	// different reasons.
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].group != rows[j].group {
			return rows[i].group < rows[j].group
		}
		a, b := answerOrder[rows[i].answer], answerOrder[rows[j].answer]
		if a != b {
			return a < b
		}
		return policyOrder(rows[i].cells[4]) < policyOrder(rows[j].cells[4])
	})
	return &software{rows: rows, others: others}
}

// write writes the tables of one section: the TLS tables, or the SSH one.
// It writes nothing, not even a heading, if the section has no software.
func (sw *software) write(text *document, report *hostreport.Report, section subject.Section) {
	names := []string{"NAME", "FOR", "POST-QUANTUM", "REASON", verdictColumn, "IN USE BY", "PATH"}
	// In plain text the details are given where something is to be
	// done. A ready item is one line.
	ready := plainVerdicts(answerText(hostreport.ReadyYes)) // as a plain cell reads
	// A row is in the SSH section if it is about SSH, and in the TLS section
	// otherwise. Both sections have the same tables, by kind.
	mine := func(r softwareRow) bool { return (r.cells[1] == "SSH") == (section == subject.SectionSSH) }
	written, any := 0, false
	for group, title := range stackGroups {
		table, readyCount, answered, shared := [][]string{}, 0, 0, 0
		columns := names
		for _, r := range sw.rows {
			if r.group == group && mine(r) {
				table = append(table, r.cells)
				switch r.answer {
				case sharesAnswer:
					shared++
				case noEffect:
				default:
					answered++
				}
				if r.answer == hostreport.ReadyYes {
					readyCount++
				}
			}
		}
		if len(table) == 0 {
			continue
		}
		if group == settingGroup {
			// A setting is not in use or classified by the policy, so its
			// table leaves out those two columns.
			columns, table = withoutColumns(names, 4, 5), withoutColumnsIn(table, 4, 5)
		}
		if !any {
			any = true
			heading(text, "SOFTWARE")
			explain(text, softwareSentence(section))
			if !sw.wroteInUse {
				sw.wroteInUse = true
				writeInUseNote(text, report)
			}
			if slices.ContainsFunc(sw.rows, func(r softwareRow) bool {
				return mine(r) && strings.HasSuffix(r.cells[6], notFromPackageMark)
			}) {
				notFromPackageNote(text)
			}
		}
		if written > 0 && !text.html && !text.markdown {
			fmt.Fprintln(text) // a blank line between the tables, in plain text
		}
		written++
		subheading(text, tableTitle(group, title, readyCount, answered, len(table)-answered-shared, shared))
		// What a table is about is said above it, before it is read.
		switch group {
		case runtimeGroup:
			note(text, "Each runtime's own settings, trust store and security providers are in Platforms.")
		case settingGroup:
			note(text, "Every setting read from the configuration of an installed service. A setting that is not listed is left to the TLS library, unless a row says the service has its own default.")
		}
		briefTable(text, 2, columns, table, func(row []string) bool { return row[2] == ready })
	}
	if !any {
		return
	}
	if sw.wroteNotes {
		return
	}
	sw.wroteNotes = true
	writeReplaced(text, report)
}

// softwareSentence says what the software tables of a section show. It also
// says what they leave out: the answer is about key exchange, and what proves
// who a server is (a certificate, a host key) is judged elsewhere.
func softwareSentence(section subject.Section) string {
	const answer = "Whether each can use post-quantum key exchange, and whether it meets the policy. "
	if section == subject.SectionSSH {
		return answer + "Host keys, which prove who the server is, are under SERVER SETTINGS."
	}
	return answer + "Certificates, which prove who a server is, are judged separately in CERTIFICATES AND KEYS."
}

// addBeforeFix adds a sentence to a reason, before the "To fix:" part if it
// has one, so that the advice stays last.
func addBeforeFix(reason, sentence string) string {
	if before, fix, found := strings.Cut(reason, ". To fix: "); found {
		return before + ". " + sentence + " To fix: " + fix
	}
	return reason + " " + sentence
}

// tableTitle is a table's heading with how many of its rows are ready, out
// of those that have an answer, and how many more are only listed. A setting
// is never ready: it holds post-quantum key exchange back or it does not, so
// the Settings table counts those that do.
func tableTitle(group int, title string, ready, answered, listed, shared int) string {
	heading := tableTitleCounts(group, title, ready, answered, listed)
	if shared == 0 {
		return heading
	}
	// Programs that have their runtime's answer are listed, not counted.
	if answered == 0 && listed == 0 {
		return fmt.Sprintf("%s (%d, answered by the Java they run on)", title, shared)
	}
	return strings.TrimSuffix(heading, ")") + fmt.Sprintf(", %d more, answered by the Java they run on)", shared)
}

// tableTitleCounts is tableTitle without the rows that share an answer.
func tableTitleCounts(group int, title string, ready, answered, listed int) string {
	switch {
	case group == settingGroup && listed == 0:
		return fmt.Sprintf("%s (%d holding back post-quantum key exchange)", title, answered)
	case group == settingGroup && answered == 0:
		return fmt.Sprintf("%s (%d with no effect seen)", title, listed)
	case group == settingGroup:
		return fmt.Sprintf("%s (%d holding back post-quantum key exchange, %d with no effect seen)", title, answered, listed)
	case listed == 0:
		return fmt.Sprintf("%s (%d of %d ready)", title, ready, answered)
	case answered == 0:
		return fmt.Sprintf("%s (%d with no post-quantum effect seen)", title, listed)
	}
	return fmt.Sprintf("%s (%d of %d ready, %d more with no post-quantum effect seen)", title, ready, answered, listed)
}

// withoutColumns is names without the columns at the given indexes.
func withoutColumns(names []string, drop ...int) []string {
	kept := []string{}
	for i, name := range names {
		if !slices.Contains(drop, i) {
			kept = append(kept, name)
		}
	}
	return kept
}

// withoutColumnsIn is withoutColumns for every row of a table.
func withoutColumnsIn(rows [][]string, drop ...int) [][]string {
	kept := make([][]string, len(rows))
	for i, row := range rows {
		kept[i] = withoutColumns(row, drop...)
	}
	return kept
}

// capitalReason gives a reason a capital first letter, as a sentence has. A
// reason that starts with a name that is written in lower case (libssh) or
// a setting (ssl_ecdh_curve, jdk.tls.namedGroups) is left as it is.
func capitalReason(reason string) string {
	word, _, _ := strings.Cut(reason, " ")
	if strings.ContainsAny(word, "_./") || word != strings.ToLower(word) || slices.Contains(lowerCaseNames, word) {
		return reason
	}
	return capitalise(reason)
}

// lowerCaseNames are names that start a reason and are never capitalised.
var lowerCaseNames = []string{"libssh", "nginx", "sshd", "httpd", "systemd"}

// capitalise gives text a capital first letter.
func capitalise(text string) string {
	if text == "" {
		return ""
	}
	first, size := utf8.DecodeRuneInString(text)
	return string(unicode.ToUpper(first)) + text[size:]
}

// stackGroups are the tables of the software, in order: libraries first, then
// the programs that bring their own cryptography, and on to what is set up
// above them. The TLS and SSH sections each draw those that have rows. The
// last holds rows with no protocol or kind (a report saved before the
// readiness answers existed), which the TLS section shows.
var stackGroups = []string{"Libraries", "Programs", "Runtimes", "Services", "Settings", "Other software"}

// The tables in stackGroups that are written differently.
const (
	runtimeGroup = 2
)

// settingGroup is the index of the Settings table in stackGroups.
const settingGroup = 4

// stackGroupOf says which table a part belongs in, by its kind.
func stackGroupOf(part hostreport.PQPart) int {
	switch part.Kind {
	case hostreport.KindProgram:
		return 1
	case hostreport.KindRuntime:
		return runtimeGroup
	case hostreport.KindService:
		return 3
	case hostreport.KindSetting:
		return settingGroup
	}
	return 0
}

// notFromPackageMark follows the path of a file no package owns, and
// notFromPackageLine explains it under the table. The package manager is
// not named: some systems have more than one (dpkg and snap, rpm and
// Flatpak), and only the system's own is asked (the user's wording,
// 2026-12-11).
const (
	notFromPackageMark = " (not from a package)"
	notFromPackageLine = "Note: where \"(not from a package)\" is shown after a path, that file was not installed by the system's package manager, so system updates will not change it. It may have come with another program or from another installer (such as pip or a vendor's setup program), or been installed manually."
)

// notFromPackageNote explains the mark under the table. A web page explains it
// beside each mark instead, behind a "?" button (help.go).
func notFromPackageNote(text *document) {
	if !text.html {
		note(text, notFromPackageLine)
	}
}

// markIf gives notFromPackageMark when the file is not from a package.
func markIf(notFromPackage bool) string {
	if notFromPackage {
		return notFromPackageMark
	}
	return ""
}

// writeOtherLibraries writes the libraries not counted in the answers
// (building blocks, copies not used for TLS, libraries inside Java
// archives) as a section of their own, just before NOTES (the user's
// choice, 2026-12-11): at the end of TLS AND SSH SOFTWARE they read as part
// of the answer. They have no answer, so they are sorted by the policy's
// verdict alone.
func writeOtherLibraries(text *document, others [][]string) {
	if len(others) == 0 {
		return
	}
	heading(text, "OTHER CRYPTOGRAPHY LIBRARIES")
	explain(text, "Not used for TLS or SSH, therefore not part of the \"Harvest now, decrypt later\" reporting.")
	sort.SliceStable(others, func(i, j int) bool { return policyOrder(others[i][2]) < policyOrder(others[j][2]) })
	headedTable(text, 2, append([][]string{{"NAME", "WHAT IT IS", verdictColumn, "PATH"}}, others...))
	if slices.ContainsFunc(others, func(cells []string) bool { return strings.HasSuffix(cells[3], notFromPackageMark) }) {
		notFromPackageNote(text)
	}
}

// usedByText is the IN USE BY cell of one part: the programs running it
// (and the ports they listen on), or for a library nothing was running,
// the installed software that links to it. "no installed software was found that links to it"
// is said only when the whole disk was searched for programs. After a scan
// that could not see every program it says "seen", as it may be in use where
// the scan could not look.
func usedByText(text *document, report *hostreport.Report, part hostreport.PQPart) string {
	running, search := report.Running, report.DiskSearch
	// Clavesight's own phrases start with a capital, as a sentence does; a
	// list of programs (below) is not capitalised, as their names are not
	// ours to change.
	switch part.Use {
	case hostreport.UseLinked:
		return capitalise(running.NoUser() + hostreport.LinkedPhrase + linkedByText(text, report, part))
	case hostreport.UseNotSeen:
		if !isLibraryPart(part) {
			return capitalise(running.Idle()) // a program, a folder or settings
		}
		if search != nil && search.WholeDisk && search.LinkFiles > 0 {
			return capitalise(running.NoUser() + hostreport.NoLinkedPhrase)
		}
		return capitalise(running.NoUser() + hostreport.PartlySearchedPhrase)
	}
	return runningByText(text, report, part)
}

// runningByText is the IN USE BY cell of a part that programs were running.
// The part's own UsedBy is cut short ("nginx, sshd and 21 more; listening on
// 25, 443, 993, ..."); a web page names a long list of programs, and a long
// list of ports, in full, each behind a button. Other formats keep the
// short form.
func runningByText(text *document, report *hostreport.Report, part hostreport.PQPart) string {
	if !text.html || part.UsedBy == "" {
		return part.UsedBy
	}
	var use hostreport.FileUse
	if facts := report.ReadinessFacts; facts != nil {
		for _, file := range facts.Files {
			if file.Path == part.Path {
				use = file
			}
		}
	}
	if running := report.Running; running != nil && len(use.Programs) == 0 {
		for _, library := range running.Replaced {
			if library.Path == part.Path {
				use = hostreport.FileUse{Path: library.Path, Programs: library.Programs, Ports: library.Ports, UDPPorts: library.UDPPorts, ProgramPorts: library.ProgramPorts}
			}
		}
	}
	names := uniqueSorted(use.Programs)
	if len(use.ProgramPorts) > 0 {
		return programsWithPorts(text, names, use.ProgramPorts)
	}
	programs, ports, hasPorts := strings.Cut(part.UsedBy, "; listening on ")
	items := portItems(use)
	// A long list of each is one button with both lists in it.
	if len(names) > popupMin && len(items) > maxPorts && hasPorts {
		both := append([]string{popupHead + "Programs:"}, names...)
		both = append(both, popupHead+"Listening on:")
		both = append(both, items...)
		return popupList(text, wording.Count(len(names), "program")+", "+wording.Count(len(items), "port"), both, true, "")
	}
	if list := popupList(text, wording.Count(len(names), "program"), names, false, ""); list != "" {
		programs = list
	}
	if !hasPorts {
		return programs
	}
	return programs + "; listening on " + portsText(text, items, ports)
}

// programsWithPorts is the IN USE BY cell when the scan recorded which
// program listens on which port: "nginx (80, 443), sshd (22)". A short list
// is written out; a long one, or one with many ports, is a button that
// opens it, each program with its ports beside it.
func programsWithPorts(text *document, names []string, listening []hostreport.ProgramPorts) string {
	ports := map[string]string{}
	count := 0
	for _, own := range listening {
		items := portItems(hostreport.FileUse{Ports: own.Ports, UDPPorts: own.UDPPorts})
		count += len(items)
		ports[own.Program] = " (" + strings.Join(items, ", ") + ")"
	}
	items := []string{}
	for _, name := range names {
		items = append(items, name+ports[name])
	}
	plain := strings.Join(items, ", ")
	return popupList(text, wording.Count(len(names), "program"), items, count > maxPorts, plain)
}

// maxPorts is how many ports the saved text gives before "...".
const maxPorts = 8

// portItems are the ports a program listens on, the TCP ports in order and
// then the UDP ones ("UDP 500").
func portItems(use hostreport.FileUse) []string {
	items := []string{}
	for _, port := range sortedInts(use.Ports) {
		items = append(items, strconv.Itoa(port))
	}
	for _, port := range sortedInts(use.UDPPorts) {
		items = append(items, "UDP "+strconv.Itoa(port))
	}
	return items
}

// portsText is the ports a program listens on. The saved text gives the
// first eight, then "..."; if there are more a web page has all of them
// behind a button.
func portsText(text *document, items []string, saved string) string {
	if len(items) <= maxPorts {
		return saved
	}
	return popupList(text, wording.Count(len(items), "port"), items, false, saved)
}

// sortedInts is the numbers without repeats, in order.
func sortedInts(numbers []int) []int {
	sorted := slices.Clone(numbers)
	slices.Sort(sorted)
	return slices.Compact(sorted)
}

// uniqueSorted is the names without repeats, in order.
func uniqueSorted(names []string) []string {
	unique := slices.Clone(names)
	sort.Strings(unique)
	return slices.Compact(unique)
}

// linkedByText names the installed software that needs a library. The
// part's own UsedBy has only the first few ("curl, wget and 40 more"); a
// web page shows those with a button that opens every name.
func linkedByText(text *document, report *hostreport.Report, part hostreport.PQPart) string {
	names := []string{}
	for _, library := range report.Libraries {
		if library.Path != part.Path {
			continue
		}
		seen := map[string]bool{}
		for _, path := range library.LinkedBy {
			if name := filepath.Base(path); !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	sort.Strings(names)
	return popupList(text, wording.Count(len(names), "program"), names, false, part.UsedBy)
}

// isLibraryPart says whether a part is a library file, which programs can
// need, rather than a program, a folder (Java) or settings.
func isLibraryPart(part hostreport.PQPart) bool {
	name := strings.ToLower(filepath.Base(part.Path))
	return strings.Contains(name, ".so") || strings.HasSuffix(name, ".dll") || strings.HasSuffix(name, ".dylib")
}

// containerImagesSentence says what the reader wants to know about the
// libraries inside container images, which are rows of the software tables
// like the others.
const containerImagesSentence = "Libraries inside container images are marked with their image in the PATH column, and always count."

// writeInUseNote says, at the top of the software, how complete the IN USE BY
// column of its tables is, and that libraries in container images count.
func writeInUseNote(text *document, report *hostreport.Report) {
	images := len(report.ContainerFolders) > 0
	running := report.Running
	if running == nil {
		if images {
			note(text, "Note: "+strings.ToLower(containerImagesSentence[:1])+containerImagesSentence[1:])
		}
		return
	}
	// Seen counts the processes that could be looked into; Hidden those
	// that could not (they need root or administrator rights).
	total := running.Seen + running.Hidden
	more := ""
	if images {
		more = " " + containerImagesSentence
	}
	if running.Complete {
		note(text, fmt.Sprintf("Note: the IN USE BY column covers all %s that were running during the scan. "+
			"Software that nothing was using is listed too, but an unused copy cannot carry traffic, so it does not count towards the overall answer at the top of the report. "+
			"The exception is software that programs on the disk need (\"installed software links to it\"): they can start at any time, so it counts.%s",
			wording.Count(total, "process"), more))
	} else if running.DebugPrivilegeOff {
		note(text, fmt.Sprintf("Note: the IN USE BY column covers only %d of the %s that were running during the scan. "+
			"Windows refused Clavesight the other %d, because the debug privilege was not switched on, so it cannot tell which software is unused. "+
			"To be safe, all the software listed counts towards the overall answer at the top of the report. "+
			"Scan again with --debug-privilege to see more.%s",
			running.Seen, wording.Count(total+running.Protected, "process"), running.Hidden+running.Protected, more))
	} else {
		note(text, fmt.Sprintf("Note: the IN USE BY column covers only %d of the %s that were running during the scan. "+
			"Clavesight could not look into the other %d, because it was not run as root or administrator, so it cannot tell which software is unused. "+
			"To be safe, all the software listed counts towards the overall answer at the top of the report. "+
			"Scan as root or administrator to see every process.%s",
			running.Seen, wording.Count(total, "process"), running.Hidden, more))
	}
	if running.Containers > 0 {
		note(text, fmt.Sprintf("Note: %s in containers or sandboxes %s not looked into.", wording.Count(running.Containers, "process"), wording.Were(running.Containers)))
	}
}

// writeReplaced lists the libraries updated on disk whose old copy is still
// running, except those that already have a row of their own in the
// software tables.
func writeReplaced(text *document, report *hostreport.Report) {
	if report.Running == nil {
		return
	}
	if replaced := replacedWithoutRow(report); len(replaced) > 0 {
		fmt.Fprintln(text) // a blank line between the parts, in plain text
		label(text, 2, "Updated on disk but still running the old copy (restart these):")
		rows := [][]string{}
		for _, library := range replaced {
			rows = append(rows, []string{library.Path, popupList(text, wording.Count(len(library.Programs), "program"), library.Programs, false, strings.Join(library.Programs, ", "))})
		}
		namedTable(text, 4, []string{"LIBRARY", "STILL USED BY"}, rows)
	}
}

// replacedWithoutRow returns the libraries updated on disk but still running
// in their old copy, leaving out those with a row of their own ("old OpenSSL
// 3.5.9 still running"), which says the same and more. What is left is a
// library no finder names, and every library in a report saved before the
// readiness answers existed.
func replacedWithoutRow(report *hostreport.Report) []hostreport.ReplacedLibrary {
	left := []hostreport.ReplacedLibrary{}
	for _, library := range report.Running.Replaced {
		if !hasRow(report, library.Path) {
			left = append(left, library)
		}
	}
	return left
}

// hasRow says whether the readiness answers hold a part for the file.
func hasRow(report *hostreport.Report, path string) bool {
	if report.PQReadiness == nil {
		return false
	}
	return slices.ContainsFunc(report.PQReadiness.Parts, func(part hostreport.PQPart) bool {
		return part.Path == path
	})
}

// tabledSubjects are the finders and host subjects whose items are rows of
// TLS AND SSH SOFTWARE.
func tabledSubjects(subjects subject.Set) []subject.Tabled {
	found := []subject.Tabled{}
	for _, finder := range subjects.Finders {
		if tabled, ok := finder.(subject.Tabled); ok {
			found = append(found, tabled)
		}
	}
	for _, host := range subjects.Hosts {
		if tabled, ok := host.(subject.Tabled); ok {
			found = append(found, tabled)
		}
	}
	return found
}

// tableFindings leaves out of a findings list the lines about libraries and
// programs that are rows in TLS AND SSH SOFTWARE, whose COMPLIANCE column says
// the same. Java, Go and .NET programs are rows only when there are
// readiness answers (a report saved before they existed has none), and Go
// programs only when they use TLS.
func tableFindings(subjects subject.Set, report *hostreport.Report, lines []string) []string {
	items := []string{}
	for _, tabled := range tabledSubjects(subjects) { // each leaves out what has no row
		items = append(items, tabled.TableItems(report)...)
	}
	kept := []string{}
	for _, line := range lines {
		inTable := false
		for _, item := range items {
			if line == item || strings.HasPrefix(line, item+" (") || strings.HasPrefix(line, item+": ") {
				inTable = true
				break
			}
		}
		if !inTable {
			kept = append(kept, line)
		}
	}
	return kept
}
