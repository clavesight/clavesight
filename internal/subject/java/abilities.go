package java

// What a Java installation does, worked out from the facts in the report: its
// version, whether its files have the post-quantum key exchange group, its
// settings, and those that running programs were started with.
//
// A program can be started with settings that override its Java's files:
// -Djdk.tls.namedGroups, which chooses the key exchange groups, and
// -Djava.security.properties, which names a file to add to java.security or
// to replace it with. They are read from the running programs (started.go), and
// MarkRunning records them on the installation they run on.
//
// They only ever weaken the answer: an installation is shared, so one
// program that switches ML-KEM on says nothing of the others.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/subject"
)

var (
	_ subject.Answering = InstallationFinder{}
	_ subject.Able      = InstallationFinder{}
	_ subject.Answering = LibraryFinder{}
	_ subject.Able      = LibraryFinder{}
)

// RunSettings are one running program's.
type RunSettings struct {
	Program          string
	NamedGroups      string
	SecurityFile     string
	SecurityReplaces bool // the file replaces java.security
}

// MarkRunning records what the programs running on an installation were
// started with, each different set of settings once. The files they name are
// read now, while they are there.
func MarkRunning(installation *javareport.Installation, runs []RunSettings, fipsOn bool) {
	done := []RunSettings{}
	for _, run := range runs {
		if slices.Contains(done, run) {
			continue
		}
		done = append(done, run)
		record := javareport.Run{Program: run.Program, NamedGroups: run.NamedGroups, SecurityFile: run.SecurityFile, SecurityReplaces: run.SecurityReplaces,
			TLSDisabledAlgorithms: []string{}, CertPathDisabledAlgorithms: []string{}}
		if run.SecurityFile != "" && len(installation.SettingsFiles) > 0 {
			readRunFile(&record, installation, fipsOn)
		}
		installation.Running = append(installation.Running, record)
	}
}

// readRunFile reads the security file a program was started with, on top of
// the installation's own settings or in their place.
func readRunFile(run *javareport.Run, installation *javareport.Installation, fipsOn bool) {
	locate := func(path string) string { return path }
	base, err := readSettings(locate, installation.Path, installation.SettingsFiles[0], fipsOn)
	if err != nil {
		run.SecurityStatus = javareport.SecurityNotRead
		return
	}
	if base.values["security.overridePropertiesFile"] == "false" {
		run.SecurityStatus = javareport.SecurityIgnored
		return
	}
	if run.SecurityReplaces {
		base.values = map[string]string{}
	}
	if base.load(locate, run.SecurityFile, map[string]string{"java.home": installation.Path}, 0) != nil {
		run.SecurityStatus = javareport.SecurityNotRead
		return
	}
	run.SecurityStatus = javareport.SecurityRead
	run.TLSDisabledAlgorithms, run.CertPathDisabledAlgorithms = inForce(base.values, tlsSetting), inForce(base.values, certPathSetting)
}

// The notes on what limits a Java (catalogue.JavaLimit). The web page adds a
// longer explanation to the last (render/output/help.go).
var limitNotes = map[catalogue.JavaLimit]string{
	catalogue.JavaWithoutGroup: catalogue.HybridGroup + " is not in this Java's TLS code",
	catalogue.JavaRefuses:      "`" + tlsSetting + "` refuses " + catalogue.HybridGroup + ", so TLS offers no ML-KEM",
	catalogue.JavaNotByDefault: catalogue.HybridGroup + " is in this Java but off by default: a program must ask for it with `" + namedGroupsProperty + "`",
	catalogue.JavaInFIPSMode:   "FIPS mode: Java loses ML-KEM, ML-DSA, EdDSA and X25519",
}

// AnswerEntries works out what each installation does.
func (InstallationFinder) AnswerEntries(report *hostreport.Report) {
	for i := range report.Java {
		answer(&report.Java[i])
	}
}

// Abilities lists what each installation does.
func (InstallationFinder) Abilities(report *hostreport.Report) []hostreport.Ability {
	list := []hostreport.Ability{}
	for _, j := range report.Java {
		note := j.CapabilitiesNote
		if note == "" {
			note = strings.Join(j.RunningSettings, "; ")
		}
		list = append(list, hostreport.Ability{Part: javareport.PartJava, Item: j.Path, Name: javareport.NameJava, Version: j.Version,
			Capabilities: j.Capabilities, Note: note, Primitives: j.Primitives, Checks: j.Checks})
	}
	return list
}

// answer works out an installation's Capabilities and the fields that go with
// them.
func answer(j *javareport.Installation) {
	seen := catalogue.JavaEvidence{Vendor: j.Vendor, Version: j.Version, HybridGroup: j.HybridGroupInFiles, ByDefault: j.HybridGroupByDefault,
		NSSFIPS: j.NSSFIPSOnly, Refused: refusesHybrid(j.TLSDisabledAlgorithms)}
	can, limit := catalogue.Java(seen)
	j.CapabilitiesNote, j.MLKEMSwitchedOff = limitNotes[limit], limit == catalogue.JavaRefuses || limit == catalogue.JavaNotByDefault

	j.Checks = []settingreport.Check{}
	if len(j.SettingsFiles) > 0 { // otherwise the settings could not be read
		j.Checks = runChecks(j.TLSDisabledAlgorithms, j.CertPathDisabledAlgorithms)
	}

	j.RunningSettings = []string{}
	offers := can.Can(catalogue.JavaTLSMLKEM) || can.Can(catalogue.JavaTLSMLKEMBackport)
	off := []string{} // what switches ML-KEM off in some program
	for _, run := range j.Running {
		if run.NamedGroups != "" && offers && !catalogue.NamesKEM(run.NamedGroups) {
			off = append(off, run.Program+" is run with `-Djdk.tls.namedGroups`, which names no ML-KEM group")
		}
		switch run.SecurityStatus {
		case javareport.SecurityNotRead:
			j.RunningSettings = append(j.RunningSettings, run.Program+" is run with its own security file, "+run.SecurityFile+", which could not be read")
		case javareport.SecurityRead:
			if offers && refusesHybrid(run.TLSDisabledAlgorithms) {
				off = append(off, run.Program+" is run with "+run.SecurityFile+", which refuses "+catalogue.HybridGroup)
			}
			if allowed := weakenChecks(j.Checks, run); len(allowed) > 0 {
				j.RunningSettings = append(j.RunningSettings, run.Program+" is run with "+run.SecurityFile+", which allows "+strings.Join(allowed, ", "))
			}
		}
	}
	if len(off) > 0 {
		seen.Refused = true
		can, _ = catalogue.Java(seen)
		j.CapabilitiesNote, j.MLKEMSwitchedOff = strings.Join(off, "; "), true
		j.RunningSettings = append(off, j.RunningSettings...)
	}
	j.Capabilities, j.Primitives = can.Capabilities, can.Primitives
}

// weakenChecks changes each check that the installation's settings pass and a
// program's own do not, and gives their names.
func weakenChecks(checks []settingreport.Check, run javareport.Run) (allowed []string) {
	for _, own := range runChecks(run.TLSDisabledAlgorithms, run.CertPathDisabledAlgorithms) {
		i := slices.IndexFunc(checks, func(c settingreport.Check) bool { return c.Name == own.Name })
		if i >= 0 && checks[i].Status == Disabled && own.Status != Disabled {
			checks[i].Status, checks[i].Detail = own.Status, "when "+run.Program+" is run"
			allowed = append(allowed, own.Name)
		}
	}
	return allowed
}

// AnswerEntries works out what each library in a Java archive can do.
func (LibraryFinder) AnswerEntries(report *hostreport.Report) {
	for i := range report.JavaLibraries {
		l := &report.JavaLibraries[i]
		can := catalogue.JavaLibrary(l.Name, javareport.LibraryPart(*l), l.FoundInFile)
		l.Capabilities, l.Primitives = can.Capabilities, can.Primitives
	}
}

// Abilities lists what each library can do.
func (LibraryFinder) Abilities(report *hostreport.Report) []hostreport.Ability {
	list := []hostreport.Ability{}
	for _, l := range report.JavaLibraries {
		list = append(list, hostreport.Ability{Part: javareport.PartJavaLibrary, Item: javareport.LibraryItem(l), Name: l.Name, Version: l.Version,
			Capabilities: l.Capabilities, Primitives: l.Primitives})
	}
	return list
}
