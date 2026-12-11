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
//     (hostscan.PQReadiness.Parts), with their answer and why;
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
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/host/hostscan"
	"github.com/clavesight/clavesight/policy"
)

// notCounted is the POST-QUANTUM column for a library that is not part of
// the TLS or SSH answers.
const notCounted = "not counted"

// answerOrder sorts the rows best first, as every report lists the best
// first (the user's choice, 2026-12-11).
var answerOrder = map[string]int{hostscan.ReadyYes: 0, hostscan.ReadyPartly: 1, hostscan.ReadyUnknown: 2, hostscan.ReadyNo: 3}

// policyOrder sorts a COMPLIANCE cell best first: recommended, acceptable,
// non-compliant, unclassified, then not assessed.
func policyOrder(cell string) int {
	for i, word := range []string{policy.Recommended, policy.Acceptable, policy.NonCompliant, policy.Unclassified} {
		if cell == word || strings.HasPrefix(cell, word+" ") || strings.HasPrefix(cell, word+";") {
			return i
		}
	}
	return 4
}

// javaPolicy is a Java installation's COMPLIANCE cell, the same in
// TLS AND SSH SOFTWARE and in JAVA: its verdict, and the weaknesses its
// settings still allow that the policy refuses.
func javaPolicy(j hostscan.Java) string {
	also := []string{}
	for _, check := range j.Checks {
		if check.Status != "disabled" && check.Classification == policy.NonCompliant {
			also = append(also, check.Name)
		}
	}
	if j.Classification == "" {
		return notAssessed("")
	}
	return policyColumn(j.Classification, j.Reason, also)
}

// libraryPurpose says what a library not counted in the answers is, when
// nothing more is known about it.
func libraryPurpose(name string) string {
	switch {
	case name == "Nettle":
		return "algorithms used by GnuTLS"
	case name == "liboqs":
		return "post-quantum algorithms, for other libraries to use"
	case strings.HasPrefix(name, "OpenSSL") && strings.HasSuffix(name, " provider"):
		return "algorithms loaded into OpenSSL"
	}
	return "a cryptography library"
}

// bouncyCastleParts says what each part of Bouncy Castle is. Only bcprov
// (and bc-fips) hold the algorithms; the other parts use them, so a part
// without "can do" is not missing anything.
var bouncyCastleParts = map[string]string{
	"bcprov":      "the algorithms",
	"bc-fips":     "the algorithms (FIPS build)",
	"bctls":       "TLS, with bcprov's algorithms",
	"bctls-fips":  "TLS, with bc-fips's algorithms",
	"bcpkix":      "certificates and signed messages, with bcprov's algorithms",
	"bcpkix-fips": "certificates and signed messages, with bc-fips's algorithms",
	"bcutil":      "shared code for the other parts",
	"bcpg":        "OpenPGP, with bcprov's algorithms",
	"bcmail":      "S/MIME email, with bcprov's algorithms",
	"bcjmail":     "S/MIME email, with bcprov's algorithms",
}

// writeCryptographyFound writes the table, then what is known about the
// programs running during the scan.
//
// It returns the rows of the libraries not counted in the answers, which
// writeOtherLibraries writes as a section of their own near the end.
func writeCryptographyFound(text *document, report *hostscan.Report) [][]string {
	heading(text, "TLS AND SSH SOFTWARE")
	explain(text, "The software on this machine that makes TLS or SSH connections: whether each can use post-quantum key exchange, and whether it meets the policy.")

	// Files no package owns: installed by hand or by other software, so
	// not updated with the system. Said in the PATH column, with one line
	// under the table explaining it (once a note each).
	notFromPackage := map[string]bool{}
	for _, l := range report.Libraries {
		notFromPackage[l.Path] = notFromPackage[l.Path] || l.NotFromPackage
	}
	for _, j := range report.Java {
		notFromPackage[j.Path] = notFromPackage[j.Path] || j.NotFromPackage
	}
	pathText := func(path string) string {
		if notFromPackage[path] {
			return path + notFromPackageMark
		}
		return path
	}

	// Each thing's verdict, found by its path, for the COMPLIANCE column.
	verdicts := map[string]string{}
	for _, l := range report.Libraries {
		verdicts[l.Path] = policyColumn(l.Classification, l.Reason, nil)
	}
	for _, j := range report.Java {
		verdicts[j.Path] = javaPolicy(j)
	}
	for _, g := range report.GoPrograms {
		also := []string{}
		for _, check := range g.Checks {
			if check.Status == "allowed" && check.Classification == policy.NonCompliant {
				also = append(also, check.Name)
			}
		}
		verdicts[g.Path] = policyColumn(g.Classification, g.Reason, also)
	}
	for _, d := range report.DotNetPrograms {
		verdicts[d.Path] = policyColumn(d.Classification, d.Reason, nil)
	}
	for _, server := range report.SSHServers {
		if server.Classification != "" {
			verdicts[server.Path] = policyColumn(server.Classification, server.Reason, nil)
		}
	}
	for _, client := range report.SSHClients {
		if client.Classification != "" {
			verdicts[client.Path] = policyColumn(client.Classification, client.Reason, nil)
		}
	}
	classification := func(path string) string {
		if verdict := verdicts[path]; verdict != "" {
			return verdict
		}
		return notAssessed("")
	}

	type row struct {
		answer string
		cells  []string
	}
	rows := []row{}
	others := [][]string{} // the libraries not counted: NAME, WHAT IT IS, POLICY, PATH

	// The stacks counted in the TLS and SSH answers. The machine's own
	// certificates and the disks have their own sections.
	counted := map[string]bool{}
	if r := report.PQReadiness; r != nil {
		shown := []hostscan.PQPart{}
		for _, part := range r.Parts {
			counted[part.Path] = true
			if part.Protocol == "TLS" || part.Protocol == "SSH" {
				shown = append(shown, part)
			}
		}
		for _, part := range hostscan.GroupParts(shown) {
			rows = append(rows, row{part.PostQuantum, []string{part.What, part.Protocol, part.PostQuantum, part.Why,
				classification(part.Path), part.UsedBy, placeText(part) + markIf(notFromPackage[part.Path])}})
		}
	}

	// Libraries not counted in the answers. A report saved before the
	// readiness answers existed has none, so nothing is known either way.
	for _, l := range report.Libraries {
		if counted[l.Path] {
			continue
		}
		if report.PQReadiness == nil {
			rows = append(rows, row{hostscan.ReadyUnknown, []string{strings.TrimSpace(l.Name + " " + l.UpstreamVersion), "", hostscan.ReadyUnknown,
				"this report has no readiness answers", classification(l.Path), "", pathText(l.Path)}})
			continue
		}
		about := []string{}
		if l.Description != "" {
			about = append(about, l.Description)
		}
		if len(l.Capabilities) > 0 {
			about = append(about, "can do: "+strings.Join(l.Capabilities, ", "))
		}
		if len(about) == 0 {
			about = append(about, libraryPurpose(l.Name))
		}
		others = append(others, []string{strings.TrimSpace(l.Name + " " + l.UpstreamVersion),
			strings.Join(about, "; "), classification(l.Path), pathText(l.Path)})
	}
	for _, l := range report.JavaLibraries {
		about := "inside a Java archive"
		if part := bouncyCastleParts[hostscan.JavaLibraryPart(l)]; part != "" && l.Name == "Bouncy Castle" {
			about += "; " + part
		}
		if len(l.Capabilities) > 0 {
			about += "; can do: " + strings.Join(l.Capabilities, ", ")
		}
		where := l.Archive
		if l.Inside != "" {
			where += "!" + l.Inside
		}
		// The part as well as the name: one library is often several
		// archives ("Bouncy Castle 1.80 (bcprov)", "... (bcpkix)").
		name := strings.TrimSpace(l.Name + " " + l.Version)
		if part := hostscan.JavaLibraryPart(l); part != "" && !strings.EqualFold(part, l.Name) {
			name += " (" + part + ")"
		}
		verdict := notAssessed("")
		if l.Classification != "" {
			verdict = policyColumn(l.Classification, l.Reason, nil)
		}
		others = append(others, []string{name, about, verdict, where})
	}

	if len(rows) == 0 {
		note(text, "(none found)")
	}
	// Best first: by the answer, then by the policy's verdict.
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := answerOrder[rows[i].answer], answerOrder[rows[j].answer]
		if a != b {
			return a < b
		}
		return policyOrder(rows[i].cells[4]) < policyOrder(rows[j].cells[4])
	})
	if len(rows) > 0 {
		table := [][]string{{"NAME", "FOR", "POST-QUANTUM", "REASON", "COMPLIANCE", "IN USE BY", "PATH"}}
		for _, r := range rows {
			table = append(table, r.cells)
		}
		headedTable(text, 2, table)
	}
	if slices.ContainsFunc(rows, func(r row) bool { return strings.HasSuffix(r.cells[6], notFromPackageMark) }) {
		note(text, notFromPackageLine)
	}
	writeRunning(text, report.Running)
	if r := report.PQReadiness; r != nil && len(r.Images) > 0 {
		fmt.Fprintln(text) // a blank line between the parts, in plain text
		label(text, 2, "Container images, each on its own:")
		rows := [][]string{{"TLS", "SSH", "IMAGE"}}
		for _, image := range r.Images {
			rows = append(rows, []string{image.TLS, image.SSH, image.Name})
		}
		headedTable(text, 4, rows)
	}
	return others
}

// notFromPackageMark follows the path of a file no package owns, and
// notFromPackageLine explains it under the table. The package manager is
// not named: some systems have more than one (dpkg and snap, rpm and
// Flatpak), and only the system's own is asked (the user's wording,
// 2026-12-11).
const (
	notFromPackageMark = " (not from a package)"
	notFromPackageLine = "Note: where \"(not from a package)\" is shown after a path, the system's package manager did not install that file, therefore system updates cannot update it. It may have been installed by hand, or by other software."
)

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
	headedTable(text, 2, append([][]string{{"NAME", "WHAT IT IS", "COMPLIANCE", "PATH"}}, others...))
	if slices.ContainsFunc(others, func(cells []string) bool { return strings.HasSuffix(cells[3], notFromPackageMark) }) {
		note(text, notFromPackageLine)
	}
}

// writeRunning says how complete the IN USE BY column is, and lists the
// libraries updated on disk whose old copy is still running.
func writeRunning(text *document, running *hostscan.RunningPrograms) {
	if running == nil {
		return
	}
	// Seen counts the programs that could be looked into; Hidden those
	// that could not (they need root or administrator rights).
	total := running.Seen + running.Hidden
	if running.Complete {
		note(text, fmt.Sprintf("IN USE BY: from all %d programs running during the scan. Where something is in use for TLS or SSH, the copies not in use do not count in the post-quantum answers.", total))
	} else {
		note(text, fmt.Sprintf("IN USE BY: from %d of the %d programs running during the scan; the other %d need root or administrator rights to look into. So something not shown as in use may still be, and every copy found counts in the post-quantum answers.",
			running.Seen, total, running.Hidden))
	}
	if running.Containers > 0 {
		note(text, fmt.Sprintf("%d program(s) in containers or sandboxes were not looked into.", running.Containers))
	}
	if len(running.Replaced) > 0 {
		fmt.Fprintln(text) // a blank line between the parts, in plain text
		label(text, 2, "Updated on disk but still running the old copy (restart these):")
		rows := [][]string{}
		for _, library := range running.Replaced {
			rows = append(rows, []string{library.Path, strings.Join(library.Programs, ", ")})
		}
		table(text, 4, rows)
	}
}

// policyColumn is a row's COMPLIANCE column: the classification, the policy's
// reason where it says more than the REASON column (which already says why
// there is no post-quantum key exchange), and what else the program allows
// that the policy does not. For example "non-compliant (end of life
// upstream since September 2023); also allows: SHA-1 handshake
// signatures, RSA keys under 2048 bits". Empty if not classified.
func policyColumn(classification, reason string, also []string) string {
	if classification == "" {
		return ""
	}
	text := classification
	if extra := extraReasons(reason); extra != "" {
		text += " (" + extra + ")"
	}
	if len(also) > 0 {
		text += "; also allows: " + strings.Join(also, ", ")
	}
	return text
}

// extraReasons is a verdict's reason without the names of the policy's
// rules ("OpenSSL-1.1: ") and without "no post-quantum key exchange", which
// the REASON column already explains.
func extraReasons(reason string) string {
	kept := []string{}
	for _, part := range strings.Split(reason, "; ") {
		if _, text, found := strings.Cut(part, ": "); found {
			part = text
		}
		if part != "" && part != policy.NoPostQuantumReason {
			kept = append(kept, part)
		}
	}
	return strings.Join(kept, "; ")
}

// tableFindings leaves out of a findings list the lines about libraries and
// programs that are rows in TLS AND SSH SOFTWARE, whose COMPLIANCE column says
// the same. Java, Go and .NET programs are rows only when there are
// readiness answers (a report saved before they existed has none), and Go
// programs only when they use TLS.
func tableFindings(report *hostscan.Report, lines []string) []string {
	items := []string{}
	for _, l := range report.Libraries {
		items = append(items, hostscan.LibraryItem(l))
	}
	for _, server := range report.SSHServers {
		items = append(items, hostscan.OpenSSHServerItem(server))
	}
	for _, l := range report.JavaLibraries {
		items = append(items, hostscan.JavaLibraryItem(l))
	}
	for _, client := range report.SSHClients {
		items = append(items, hostscan.OpenSSHClientItem(client))
	}
	if report.PQReadiness != nil {
		for _, j := range report.Java {
			items = append(items, hostscan.JavaItem(j))
		}
		for _, g := range report.GoPrograms {
			if g.UsesTLS {
				items = append(items, hostscan.GoItem(g))
			}
		}
		for _, d := range report.DotNetPrograms {
			items = append(items, hostscan.DotNetItem(d))
		}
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
