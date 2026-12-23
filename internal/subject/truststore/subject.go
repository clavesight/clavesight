package truststore

// The trust stores as a subject (see package subject): reading is in
// collect.go and the reader files; this file judges the roots, draws the
// TRUST STORES section, finds the files the disk search must note and adds
// the CBOM components.

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name.
const Name = "trust-stores"

// The topics the disk search notes files under for the trust stores (see
// subject.Found): CA bundles that programs carry, and the certificate files
// of RubyGems' ssl_certs folders. The programs with a list of their own are
// noted by the finders that know them (libraries, Go programs).
const (
	BundleTopic   subject.Topic = "ca-bundle"
	RubyGemsTopic subject.Topic = "rubygems-certificate"
)

// Subject is the trust stores as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host     = Subject{}
	_ subject.Placed   = Subject{}
	_ subject.Searcher = Subject{}
	_ subject.Showing  = Subject{}
	_ subject.Rooting  = Subject{}
)

// Place says the section is drawn after the OpenSSL configurations, where it
// always was (see subject.Placed).
func (Subject) Place() subject.Place { return subject.PlaceAfterConfigs }

func (Subject) Name() string { return Name }

// Shown says which findings the section shows with their verdicts (see
// subject.Showing).
func (Subject) Shown() subject.Shown {
	return subject.Shown{Starts: []string{"Trusted root CA "}}
}

// ReadinessAnswer is empty: the roots give no readiness answer of their
// own (there are no post-quantum roots yet).
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

func (Subject) Present(report *hostreport.Report) bool {
	return len(report.TrustStores) > 0 || len(report.RefusedCAs) > 0
}

// Readiness gives no parts.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// Search notes the CA bundles and RubyGems certificates the disk search
// passes, for Collect to read (they are in the containers' folders are not
// read).
func (Subject) Search(_ *hostreport.Report, _ string, found subject.Found) subject.Search {
	return &search{found: found}
}

// search is the trust stores' part of one disk search.
type search struct{ found subject.Found }

// ByName never picks a file out: the files noted are also read by others.
func (*search) ByName(string, string, fs.DirEntry) subject.Outcome { return subject.Continue }

// Inspect notes CA bundles that programs carry, and RubyGems' own
// certificates for rubygems.org, one file each. Those in containers are not
// read.
func (s *search) Inspect(path, _ string, entry fs.DirEntry) {
	if !entry.Type().IsRegular() || containers.Top(path) != "" {
		return
	}
	if MayBeBundle(path) {
		s.found.Note(BundleTopic, path)
	}
	if IsRubyGemsCertificate(path) {
		s.found.Note(RubyGemsTopic, path)
	}
}

// Finish has nothing to do.
func (*search) Finish() {}

// Judge classifies the key of every trusted root with the policy's rules for
// roots, as a root in a server's chain is classified. (A root's own signature
// is never classified: nothing relies on it.) The same root is often in
// several stores; it gets one finding, naming them all.
//
// A root from the distribution's own list that fails only because its key is
// quantum-vulnerable (judgement.RootKeyReason) is counted, not listed: a
// machine trusts over a hundred of them, only the CA can replace any, and
// the same ones are on every machine. Every other root, a root added locally
// above all, has its own finding.
func (Subject) Judge(report *hostreport.Report, c subject.Classifier, f subject.HostFindings) {
	order := []string{}
	stores := map[string][]string{}
	verdicts := map[string]judgement.Verdict{}
	names := map[string]string{}
	countedStores := []string{}
	for i := range report.TrustStores {
		store := &report.TrustStores[i]
		for k := range store.Roots {
			root := &store.Roots[k]
			key := &root.PublicKey
			// Named as the network scan names a root's key.
			verdict := c.ClassifyAs(subject.ProtocolTLS, subject.UseCertificateAuthorityRoot,
				key.Text()+" in root CA certificate "+trustreport.RootName(*root),
				certinfo.KeyPrimitives(key.Algorithm, int(key.Bits), key.Curve))
			f.Judge(trustreport.PartTrustedRoot, root.SHA256Fingerprint, verdict)
			fingerprint := root.SHA256Fingerprint
			if _, seen := verdicts[fingerprint]; !seen {
				order = append(order, fingerprint)
				verdicts[fingerprint] = verdict
				names[fingerprint] = trustreport.RootName(*root) + " (" + key.Text() + " key)"
			}
			stores[fingerprint] = append(stores[fingerprint], store.Path)
		}
	}
	counted := countedRoots(report.TrustStores, func(fingerprint string) judgement.Verdict { return verdicts[fingerprint] })
	for _, fingerprint := range order {
		if counted[fingerprint] {
			for _, path := range stores[fingerprint] {
				if !slices.Contains(countedStores, path) {
					countedStores = append(countedStores, path)
				}
			}
			continue
		}
		f.NoteItem("Trusted root CA "+names[fingerprint]+" in "+strings.Join(stores[fingerprint], ", "), verdicts[fingerprint])
	}
	if len(counted) > 0 {
		f.NoteItem(fmt.Sprintf("%d trusted root CAs from the distribution in %s", len(counted), strings.Join(countedStores, ", ")),
			judgement.Because(judgement.NonCompliant, judgement.RootKeyReason))
	}
}

// countedRoots gives the fingerprints of the roots that are counted rather
// than listed (see Judge): the distribution's own in every store that has them,
// whose verdict is only that the key is quantum-vulnerable. One that someone
// also added is theirs to act on, so it is listed. A single root is named too,
// as there is nothing to count. The findings and the drawn section both ask
// here, so that they agree.
func countedRoots(stores []trustreport.Store, verdictOf func(fingerprint string) judgement.Verdict) map[string]bool {
	counted := map[string]bool{}
	listed := map[string]bool{}
	for _, store := range stores {
		for _, root := range store.Roots {
			fingerprint := root.SHA256Fingerprint
			if root.Source == trustreport.SourceDistribution && verdictOf(fingerprint).FailsOnlyFor(judgement.RootKeyReason) {
				counted[fingerprint] = true
			} else {
				listed[fingerprint] = true
			}
		}
	}
	for fingerprint := range listed {
		delete(counted, fingerprint)
	}
	if len(counted) == 1 {
		return nil
	}
	return counted
}

// Draw shows the trust stores in three tables rather than a
// block per store, so it is easy to see where one store ends: the stores
// themselves, the roots that need attention (non-compliant, not covered by
// the policy, or not CA certificates), and the roots added locally. A root
// found in several stores is one row naming them all. The full lists of
// roots, in the JSON, are long and mostly the same on every machine.
// Draw writes the TRUST STORES section.
func (Subject) Draw(report *hostreport.Report, v *judgement.Report, _ *hostreport.PQReadiness, d subject.Drawing) {
	stores, refused, windows := report.TrustStores, report.RefusedCAs, report.Machine.OS == "windows"
	d.Heading("TRUST STORES")
	d.Explain("This section lists the trust stores on this machine: the root certificate authorities that its software trusts.")
	if len(stores) == 0 {
		d.Note("(none found)")
	}

	// One row per store.
	if len(stores) > 0 {
		// The long columns last, so the short ones stay together. Each
		// different note gets a number, given in the KIND column and
		// explained under the table.
		rows := [][]string{{"STORE", "KIND", "ROOTS", "NOT IN SYSTEM STORE", "IGNORED", "DEFAULT FOR", "LINKED FROM", "IDENTICAL COPIES"}}
		notes := []string{}
		extra := false // some store trusts roots the system store does not
		for _, store := range stores {
			kind := store.Kind
			if store.Note != "" {
				number := slices.Index(notes, store.Note) + 1
				if number == 0 {
					notes = append(notes, store.Note)
					number = len(notes)
				}
				kind += fmt.Sprintf(" (note %d)", number)
			}
			copies := []string{}
			for _, name := range store.AlsoAt {
				if !slices.Contains(store.Links, name) {
					copies = append(copies, name)
				}
			}
			roots := fmt.Sprintf("%d", len(store.Roots))
			if store.AddedLocally > 0 {
				roots += fmt.Sprintf(" (%d added locally)", store.AddedLocally)
			}
			leftOut := []string{}
			if store.ExpiredLeftOut > 0 {
				leftOut = append(leftOut, fmt.Sprintf("%d expired", store.ExpiredLeftOut))
			}
			if store.NotSelfSignedLeftOut > 0 {
				leftOut = append(leftOut, fmt.Sprintf("%d not roots", store.NotSelfSignedLeftOut))
			}
			notInSystem := ""
			if store.NotInSystemStore > 0 {
				notInSystem = fmt.Sprintf("%d", store.NotInSystemStore)
				extra = true
			}
			rows = append(rows, []string{store.Path, kind, roots, notInSystem, strings.Join(leftOut, ", "), strings.Join(store.UsedBy, ", "),
				strings.Join(store.Links, ", "), strings.Join(copies, ", ")})
		}
		// What a column says is explained above the table, to be read before
		// it; the numbered notes, which are about particular rows, follow it.
		if extra {
			d.Note("The NOT IN SYSTEM STORE column is a count of the particular store's roots which " + systemStoreName(stores) + " does not trust. " +
				"A program using this store trusts them anyway; often it is an old copy that still holds roots the system has since removed, " +
				"and it will not receive post-quantum roots when the system does. The JSON report names them.")
		}
		d.HeadedTable(2, rows)
		for i, noteText := range notes {
			d.Note(fmt.Sprintf("Note %d: %s.", i+1, upperFirst(noteText)))
		}
	}

	// The roots needing attention and those added locally, each root once
	// with every store it is in (matched by fingerprint).
	type rootRow struct {
		cells       []string
		stores      []string
		fingerprint string
	}
	collect := func(wanted func(trustreport.Root) (bool, string)) []*rootRow {
		rows := []*rootRow{}
		seen := map[string]*rootRow{}
		for _, store := range stores {
			for _, root := range store.Roots {
				want, from := wanted(root)
				if !want {
					continue
				}
				key := root.SHA256Fingerprint
				if key == "" {
					key = root.Subject + "|" + store.Path
				}
				if row := seen[key]; row != nil {
					row.stores = append(row.stores, store.Path)
					continue
				}
				name := certinfo.CertificateName(root.Subject, nil, root.SHA256Fingerprint)
				if root.NotACA {
					name += " (not a CA certificate: trusted only as itself)"
				}
				if len(root.TrustedFor) > 0 {
					name += " (trusted for " + strings.Join(root.TrustedFor, ", ") + ")"
				}
				for _, limit := range root.Limits {
					name += " (" + limit + ")"
				}
				key2 := root.PublicKey
				verdict := v.Of(trustreport.PartTrustedRoot, root.SHA256Fingerprint)
				cells := []string{name, certinfo.KeyText(key2.Algorithm, int(key2.Bits), key2.Curve), formatDate(root.NotAfter), d.RootVerdict(verdict)}
				if from != "" {
					cells = append(cells, from)
				}
				row := &rootRow{cells: cells, stores: []string{store.Path}, fingerprint: root.SHA256Fingerprint}
				seen[key] = row
				rows = append(rows, row)
			}
		}
		return rows
	}
	// write writes one table of roots; missingFrom, if given, adds a
	// last column naming the stores a root is missing from.
	// write draws a label, then the note that explains the table if there is
	// one (said above the table, to be read before it), then the table.
	write := func(title string, columns []string, rows []*rootRow, missingFrom func(*rootRow) string, about string) {
		d.Gap()
		d.Label(2, title)
		if len(rows) > 0 && about != "" {
			d.NoteAt(4, about)
		}
		if len(rows) == 0 {
			d.NoteAt(4, "(none found)")
			return
		}
		header := append(columns, "IN STORES")
		if missingFrom != nil {
			header = append(header, "NOT IN JAVA STORES")
		}
		table := [][]string{header}
		for _, row := range rows {
			cells := append(row.cells, strings.Join(row.stores, ", "))
			if missingFrom != nil {
				cells = append(cells, missingFrom(row))
			}
			table = append(table, cells)
		}
		d.HeadedTable(4, table)
	}

	// The roots whose key fails the policy for a reason of their own: a key
	// weak even without a quantum computer (RSA 1024 bits), or one the
	// user's policy refuses. Every root key is quantum-vulnerable today
	// (there are no post-quantum roots yet), and a machine trusts over a
	// hundred from its distribution, so those that fail for that alone are
	// counted below the table, as in the findings (Judge), not listed. A
	// root is judged by its key only: its own signature is not relied on.
	// Only written when there are some.
	counted := countedRoots(stores, func(fingerprint string) judgement.Verdict {
		return v.Of(trustreport.PartTrustedRoot, fingerprint)
	})
	weak := collect(func(root trustreport.Root) (bool, string) {
		c := v.Of(trustreport.PartTrustedRoot, root.SHA256Fingerprint).Classification
		return (c == judgement.NonCompliant || c == judgement.NotCovered) && !counted[root.SHA256Fingerprint], ""
	})
	countedNote := ""
	if len(counted) > 0 {
		countedNote = fmt.Sprintf("%d root certificates from the distribution have quantum-vulnerable keys, which only their CAs can replace. They are counted in the findings, not listed.", len(counted))
	}
	switch {
	case len(weak) > 0:
		write("Non-compliant root certificates (a weak key, or one a policy rule refuses):",
			[]string{"ROOT", "KEY", "UNTIL", d.VerdictColumn()}, weak, nil, countedNote)
	case countedNote != "":
		d.Gap()
		d.NoteAt(4, countedNote)
	}

	local := collect(func(root trustreport.Root) (bool, string) {
		switch root.Source {
		case trustreport.SourceAddedLocally:
			return true, root.AddedFrom
		case trustreport.SourceGroupPolicy, trustreport.SourceActiveDirectory:
			return true, root.Source
		}
		return false, ""
	})
	title := "Locally added root certificates:"
	if windows {
		title = "Root certificates added locally, by group policy or by Active Directory:"
	}
	// The Java stores each root added locally is missing from.
	missing := map[string][]string{} // fingerprint -> stores
	for _, store := range stores {
		for _, m := range store.MissingAddedLocally {
			missing[m.SHA256Fingerprint] = append(missing[m.SHA256Fingerprint], store.Path)
		}
	}
	var missingFrom func(*rootRow) string
	if len(missing) > 0 {
		missingFrom = func(row *rootRow) string { return strings.Join(missing[row.fingerprint], ", ") }
	}
	// A trust store that lacks a root added locally: the column that says
	// which is explained above the table.
	javaNote := ""
	if len(missing) > 0 && len(local) > 0 {
		hint := ""
		if windows {
			hint = " (such as Windows' own, with -Djavax.net.ssl.trustStoreType=Windows-ROOT)"
		}
		// Java trusts only its own cacerts file. A distribution's Java
		// links it to one rebuilt from the system's CAs (Debian's
		// /etc/ssl/certs/java/cacerts, Red Hat's extracted java/cacerts),
		// so it gets a root added locally; a Java installed by hand or
		// bundled with a program has its own copy, which nothing updates.
		javaNote = "The NOT IN JAVA STORES column lists the Java trust stores without the root. Java trusts only its own store (`cacerts`): " +
			"a Java from the distribution uses one rebuilt from the system's root certificates, so it has the root, but a Java installed by hand " +
			"or bundled with a program has its own copy, which nothing updates. Java programs using these stores will not trust the root: " +
			"import it into them with `keytool`, or have the program use a store that has it" + hint + "."
	}
	write(title, []string{"ROOT", "KEY", "UNTIL", d.VerdictColumn(), "FROM"}, local, missingFrom, javaNote)

	if len(refused) > 0 {
		d.Gap()
		d.Label(2, "Disabled root certificates:")
		rows := [][]string{}
		for _, r := range refused {
			rows = append(rows, []string{r.Path + ":", withNote(fmt.Sprintf("%d", r.Count), r.Note)})
		}
		d.Table(4, rows)
	}
}

// systemStoreName names the system's own store for the NOT IN SYSTEM
// STORE note: its path when there is one store of that kind, otherwise
// "the system store".
func systemStoreName(stores []trustreport.Store) string {
	paths := []string{}
	for _, store := range stores {
		if store.Kind == trustreport.StoreSystem {
			paths = append(paths, store.Path)
		}
	}
	if len(paths) == 1 {
		return "the system store (" + paths[0] + ")"
	}
	return "the system store"
}

// AddToCBOM describes the trust stores on the machine's component (one
// clavesight:trust-store property each, and the refused CAs), and adds a
// certificate component for every trusted root. All of them, not only the
// weak ones: an inventory must answer questions such as "which machines
// still trust this CA?" when a CA is distrusted. In an environment CBOM
// each root is one component, shared by every host that trusts it, so the
// long lists cost little there.
//
// The certificate component holds only facts about the certificate, so the
// environment CBOM can share it between hosts and with the servers whose
// chains lead to it. A root with something more to say on this machine
// (added locally, from Group Policy, trusted only for some uses, not a CA)
// also gets a clavesight:trusted-root property of the host, naming its store.
// A plain root from the operating system's list gets none: hundreds of
// identical lines would say nothing the host's dependencies do not, and the
// JSON report says which stores hold it.
func (Subject) AddToCBOM(report *hostreport.Report, b subject.CBOM) {
	for _, store := range report.TrustStores {
		text := fmt.Sprintf("%s (%s): %d roots, %d added locally, %d expired and %d not self-signed left out",
			store.Path, store.Kind, len(store.Roots), store.AddedLocally, store.ExpiredLeftOut, store.NotSelfSignedLeftOut)
		if len(store.AlsoAt) > 0 {
			text += "; same list at " + strings.Join(store.AlsoAt, ", ")
		}
		if len(store.UsedBy) > 0 {
			text += "; default for " + strings.Join(store.UsedBy, ", ")
		}
		b.AddMachineProperty(subject.Property{Name: "clavesight:trust-store", Value: text})

		for _, root := range store.Roots {
			ref := b.AddCertificate(subject.RootCertificate(root))
			plain := root.Source == trustreport.SourceDistribution && len(root.TrustedFor) == 0 && len(root.Limits) == 0 && !root.NotACA
			if plain {
				continue
			}
			text := ref + " in " + store.Path
			switch root.Source {
			case trustreport.SourceAddedLocally:
				text += "; added locally from " + root.AddedFrom
			case trustreport.SourceGroupPolicy, trustreport.SourceActiveDirectory:
				text += "; from " + root.Source
			}
			if len(root.TrustedFor) > 0 {
				text += "; trusted for " + strings.Join(root.TrustedFor, ", ")
			}
			for _, limit := range root.Limits {
				text += "; " + limit
			}
			if root.NotACA {
				text += "; not a CA certificate, trusted only as itself"
			}
			b.AddMachineProperty(subject.Property{Name: "clavesight:trusted-root", Value: text})
		}
	}
	for _, refused := range report.RefusedCAs {
		b.AddMachineProperty(subject.Property{Name: "clavesight:refused-cas",
			Value: fmt.Sprintf("%s: %d", refused.Path, refused.Count)})
	}
}

// formatDate writes a date as the reports do: 2026-12-13.
func formatDate(t time.Time) string { return t.UTC().Format("2006-01-02") }

// withNote adds a note in brackets after a value.
func withNote(value, note string) string {
	if note == "" {
		return value
	}
	return value + " (" + note + ")"
}

// upperFirst makes the first letter a capital.
func upperFirst(words string) string {
	if words == "" {
		return words
	}
	return strings.ToUpper(words[:1]) + words[1:]
}

// TrustedRoots gives the roots in every trust store (subject.Rooting).
func (Subject) TrustedRoots(report *hostreport.Report) []trustreport.Root {
	roots := []trustreport.Root{}
	for _, store := range report.TrustStores {
		roots = append(roots, store.Roots...)
	}
	return roots
}

// Section says where in the host report the part is drawn (see subject.Sectioned).
func (Subject) Section() subject.Section { return subject.SectionCertificates }
