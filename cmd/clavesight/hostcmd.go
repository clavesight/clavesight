package main

// This file runs "clavesight host": a scan of the machine clavesight runs
// on (see package hostscan).
//
//	clavesight host                          save to clavesight.jsonl, print a summary
//	clavesight host -report text             also print the full report (or markdown,
//	                                         html, json, cbom)
//	clavesight host -save results.jsonl      save to another results file
//	clavesight host -save none               save nothing
//	clavesight host -skip-path /srv/share    leave a folder out of the search
//	clavesight host -include-caches          search caches too
//	clavesight host -probe-services          also connect to listening services
//
// The flags it shares with the network scan (-report, -save and the older
// options they replaced, -compact, -policy, -save, -site, -machine) mean the same in
// both (formatflag.go).

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/scan/host/hostscan"
	"github.com/clavesight/clavesight/internal/scan/machineid"
)

// hostMemoryTarget is the memory Go is asked to stay under during a host
// scan, so that it frees finished data sooner. It is not a cap: a scan that
// needs more gets it. A scan of a desktop with two browsers peaked at about
// 480 MB without it and 285 MB with it, in the same time.
const hostMemoryTarget = 256 << 20

// setMemoryTarget sets hostMemoryTarget, unless the user has chosen their
// own with GOMEMLIMIT, which Go has then applied already.
func setMemoryTarget() {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(hostMemoryTarget)
	}
}

// hostCommand runs the host scan with the command-line arguments after
// "host", and returns the exit code: 0 if all went well, 1 if the report
// could not be printed or saved, 2 for a mistake on the command line or
// in the policy file.
func hostCommand(args []string) int {
	flags := flag.NewFlagSet("clavesight host", flag.ContinueOnError)
	reportTyped := flags.String("report", "", "print the full report instead of a summary: text, json, markdown (for a ticket or a wiki), html (one web page) or cbom (a CycloneDX 1.7 Cryptography Bill of Materials)")
	compact := flags.Bool("compact", false, "with -report json or cbom: print the JSON on one line instead of indented")
	policyFile := flags.String("policy", "", "security policy file (JSON) used to classify the results (default: the built-in policy)")
	saveTyped := flags.String("save", defaultSaveFile, "the results file (JSON Lines) the report is added to; build an environment-wide CBOM from it with \"clavesight -from file -report cbom\". \"none\" saves nothing; \"-\" writes the result to standard output instead")
	site := flags.String("site", "", "the name of the network this machine is in (for example london), saved with the result")
	searchPath := flags.String("search-path", "", "search only these folders for bundled copies and programs, separated by commas (for example /opt,/srv), instead of the whole machine")
	skipPath := flags.String("skip-path", "", "do not search these folders, separated by commas (for example a file server's storage area)")
	includeCaches := flags.Bool("include-caches", false, "search caches too (~/.cache, Go's module cache, ~/Library/Caches, Windows temporary folders), which are left out by default")
	probeServices := flags.Bool("probe-services", false, "also connect to the services listening on this machine, to see whether they accept post-quantum key exchange (the connections show in their logs)")
	machine := flags.String("machine", "", "the name to give this machine, instead of its host name and detected machine ID (for cloned virtual machines, which can share an ID)")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: clavesight host [flags]")
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "Reports on the machine Clavesight runs on: its cryptographic libraries,")
		fmt.Fprintln(stderr, "packages, FIPS mode, crypto policy, OpenSSL settings and Java; on Windows also")
		fmt.Fprintln(stderr, "SChannel's settings, Windows' cryptography and installed programs. It")
		fmt.Fprintln(stderr, "also searches all local disks for bundled copies and programs, which can take")
		fmt.Fprintln(stderr, "minutes: leave large data folders out with -skip-path FOLDER.")
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "Flags:")
		flags.PrintDefaults()
	}
	if err := checkRetiredFlags(args); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2 // the flag package has already said what was wrong
	}

	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "error: clavesight host scans this machine and takes no host or port (got %q)\n", flags.Arg(0))
		return 2
	}
	setMemoryTarget()
	searchPaths := pathList(*searchPath)
	skipPaths := pathList(*skipPath)
	format, err := chooseFormat(*reportTyped, "clavesight host", scanFormats)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	wantReport := *reportTyped != ""
	if err := checkFlagUse(flagUse{given: flagsGiven(flags), format: format, report: wantReport}); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	dest := chooseDestination(*saveTyped, flagsGiven(flags)["save"])
	if err := checkReportAndSave(wantReport, dest); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	// Find a results file that cannot be written now, not after the
	// minutes a disk search can take.
	if err := dest.check(); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	securityPolicy := policy.Default(subjects)
	if *policyFile != "" {
		var err error
		securityPolicy, err = policy.Load(*policyFile, subjects)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 2
		}
		printPolicyWarnings(securityPolicy)
	}

	// The same machine identity as the results file uses, so the report
	// and the saved record agree.
	origin := machineid.ThisMachine(*machine)
	options := hostscan.Options{
		Policy:          securityPolicy,
		MachineName:     *machine,
		MachineID:       origin.ID,
		MachineIDSource: origin.IDSource,
		SearchPaths:     searchPaths,
		SkipPaths:       skipPaths,
		IncludeCaches:   *includeCaches,
		ProbeServices:   *probeServices,
	}
	report := scanShowingProgress(options)

	exitCode := 0
	notes := dest.messages()
	if wantReport {
		w := newReportWriter(format, report.Machine.HostName)
		err = errors.Join(writeHost(w, report, format, *compact), w.Close())
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			exitCode = 1
		}
		notes = stderr // standard output holds the report
	} else {
		writeBrief(notes, report.Machine.HostName, output.BriefHost(subjects, report))
	}
	if report.Machine.Administrator.IsNo() {
		fmt.Fprintln(notes, notAdministrator(runtime.GOOS))
	}
	if err := dest.save(results.NewHostRecord(report, origin, *site)); err != nil {
		exitCode = 1
	}
	dest.afterScan(notes, 1, report.Machine.HostName, *site)
	return exitCode
}

// scanShowingProgress scans the machine, showing how far it has got if a
// person is watching (progress.go).
func scanShowingProgress(options hostscan.Options) *hostreport.Report {
	if watched() {
		progress := startProgress(time.Second)
		defer progress.finish()
		options.Progress = progress
	}
	return hostscan.Scan(options)
}

// pathList splits a comma-separated list of folders. A relative path means
// one under the current folder, so each is made absolute.
func pathList(list string) []string {
	paths := []string{}
	for _, path := range strings.Split(list, ",") {
		if path = strings.TrimSpace(path); path == "" {
			continue
		}
		if absolute, err := filepath.Abs(path); err == nil {
			path = absolute
		}
		paths = append(paths, path)
	}
	return paths
}

// notAdministrator is what a host scan run without administrator rights says
// after its summary, so that nobody has to find it out from the report. It
// names the account to use, not a way of becoming it: there are several.
func notAdministrator(system string) string {
	account, how := "root", "as root"
	if system == "windows" {
		account, how = "administrator", "as administrator"
	}
	return "\nSome things could not be seen without " + account + " rights. For a fuller answer, run the same command " + how + "."
}
