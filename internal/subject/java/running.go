package java

// A program can be started with settings that override its Java's files:
// -Djdk.tls.namedGroups, which chooses the key exchange groups, and
// -Djava.security.properties, which names a file to add to java.security or
// to replace it with. The host scan reads them from the running programs, and
// ApplyRunning marks the installation they run on.
//
// They only ever weaken the answer: an installation is shared, so one
// program that switches ML-KEM on says nothing of the others.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// RunSettings are one running program's.
type RunSettings struct {
	Program          string
	NamedGroups      string
	SecurityFile     string
	SecurityReplaces bool // the file replaces java.security
}

// ApplyRunning changes an installation's answer and checks by what the
// programs running on it were started with.
func ApplyRunning(installation *hostreport.Java, runs []RunSettings, fipsOn bool) {
	locate := func(path string) string { return path }
	for _, run := range runs {
		if run.NamedGroups != "" && !strings.Contains(strings.ToLower(run.NamedGroups), "mlkem") {
			switchOff(installation, run.Program+" is run with `-D"+"jdk.tls.namedGroups`, which names no ML-KEM group")
		}
		if run.SecurityFile == "" || len(installation.SettingsFiles) == 0 {
			continue
		}
		base, err := readSettings(locate, installation.Path, installation.SettingsFiles[0], fipsOn)
		if err != nil || base.values["security.overridePropertiesFile"] == "false" {
			continue // Java then ignores the file
		}
		if run.SecurityReplaces {
			base.values = map[string]string{}
		}
		if base.load(locate, run.SecurityFile, map[string]string{"java.home": installation.Path}, 0) != nil {
			note(installation, run.Program+" is run with its own security file, "+run.SecurityFile+", which could not be read")
			continue
		}
		if tlsMLKEMRefused(base.values) {
			switchOff(installation, run.Program+" is run with "+run.SecurityFile+", which refuses X25519MLKEM768")
		}
		allowed := []string{}
		for _, check := range runChecks(base.values) {
			i := slices.IndexFunc(installation.Checks, func(c hostreport.JavaCheck) bool { return c.Name == check.Name })
			if i >= 0 && installation.Checks[i].Status == Disabled && check.Status != Disabled {
				installation.Checks[i].Status, installation.Checks[i].Detail = check.Status, "when "+run.Program+" is run"
				allowed = append(allowed, check.Name)
			}
		}
		if len(allowed) > 0 {
			note(installation, run.Program+" is run with "+run.SecurityFile+", which allows "+strings.Join(allowed, ", "))
		}
	}
}

// note adds a running setting, once.
func note(installation *hostreport.Java, text string) {
	if !slices.Contains(installation.RunningSettings, text) {
		installation.RunningSettings = append(installation.RunningSettings, text)
	}
}

// switchOff takes ML-KEM from an installation that has it, or may.
func switchOff(installation *hostreport.Java, why string) {
	has := func(capability string) bool {
		return capability == CapabilityTLSMLKEM || capability == CapabilityTLSMLKEMBackport
	}
	off := slices.Contains(installation.Primitives, primitiveTLSMLKEMOff)
	if !off && !slices.ContainsFunc(installation.Capabilities, has) {
		return // it has none to lose
	}
	if off && len(installation.RunningSettings) == 0 {
		return // its own files already switch it off
	}
	note(installation, why)
	installation.Capabilities = slices.DeleteFunc(installation.Capabilities, has)
	installation.Primitives = slices.DeleteFunc(installation.Primitives, func(p string) bool { return p == primitiveTLSMLKEMBackport })
	if !off {
		installation.Primitives = append(installation.Primitives, primitiveTLSMLKEMOff)
	}
	installation.CapabilitiesNote = strings.Join(installation.RunningSettings, "; ")
}
