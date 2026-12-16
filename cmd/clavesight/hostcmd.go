package main

// This file runs "clavesight host": a scan of the machine clavesight runs
// on (see package hostscan).
//
//	clavesight host                          text report
//	clavesight host -format markdown         Markdown
//	clavesight host -format html             one web page
//	clavesight host -format json             JSON
//	clavesight host -format cbom             CycloneDX CBOM
//	clavesight host -save results.jsonl      also add it to a results file
//	clavesight host -skip-path /srv/share    leave a folder out of the search
//	clavesight host -include-caches          search caches too
//	clavesight host -probe-services          also connect to listening services
//
// The flags it shares with the network scan (-format and the older options
// it replaced, -compact, -policy, -save, -site, -machine) mean the same in
// both (formatflag.go).

import (
	"flag"
	"fmt"
	"github.com/clavesight/clavesight/internal/subject/list"
	"os"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/scan/host/hostscan"
)

// hostCommand runs the host scan with the command-line arguments after
// "host", and returns the exit code: 0 if all went well, 1 if the report
// could not be printed or saved, 2 for a mistake on the command line or
// in the policy file.
func hostCommand(args []string) int {
	flags := flag.NewFlagSet("clavesight host", flag.ContinueOnError)
	formats := addFormatFlags(flags, "how to print the report: text (the default), json, markdown (for a ticket or a wiki), html (one web page) or cbom (a CycloneDX 1.7 Cryptography Bill of Materials)", hostOldFlags)
	compact := flags.Bool("compact", false, "with -format json or cbom: print the JSON on one line instead of indented")
	policyFile := flags.String("policy", "", "security policy file (JSON) used to classify the results (default: the built-in policy)")
	saves := addSaveFlags(flags, "also add the report to the end of this results file (JSON Lines); build an environment-wide CBOM from it with \"clavesight -from file -format cbom\"")
	site := flags.String("site", "", "with -save: the name of the network this machine is in (for example london), saved with the result")
	searchPath := flags.String("search-path", "", "search only these folders for bundled copies and programs, separated by commas (for example /opt,/srv), instead of the whole machine")
	skipPath := flags.String("skip-path", "", "do not search these folders, separated by commas (for example a file server's storage area)")
	includeCaches := flags.Bool("include-caches", false, "search caches too (~/.cache, Go's module cache, ~/Library/Caches, Windows temporary folders), which are left out by default")
	probeServices := flags.Bool("probe-services", false, "also connect to the services listening on this machine, to see whether they accept post-quantum key exchange (the connections show in their logs)")
	machine := flags.String("machine", "", "the name to give this machine, instead of its host name and detected machine ID (for cloned virtual machines, which can share an ID)")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: clavesight host [flags]")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "Reports on the machine clavesight runs on: its cryptographic libraries,")
		fmt.Fprintln(os.Stderr, "packages, FIPS mode, crypto policy, OpenSSL settings and Java; on Windows also")
		fmt.Fprintln(os.Stderr, "SChannel's settings, Windows' cryptography and installed programs. It")
		fmt.Fprintln(os.Stderr, "also searches all local disks for bundled copies and programs, which can take")
		fmt.Fprintln(os.Stderr, "minutes: leave large data folders out with -skip-path.")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "Flags:")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2 // the flag package has already said what was wrong
	}

	if flags.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "error: clavesight host scans this machine and takes no host or port (got %q)\n", flags.Arg(0))
		return 2
	}
	searchPaths := pathList(*searchPath)
	skipPaths := pathList(*skipPath)
	// The older names of -format and -save still work, with a warning
	// (printed below, once the command line has passed its checks).
	saveFile, saveWarning, err := saves.path()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	format, err := formats.choose("clavesight host", scanFormats)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	if err := checkFlagUse(flagUse{given: flagsGiven(flags), format: format}); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	printWarnings(formats.warnings())
	if saveWarning != "" {
		printWarnings([]string{saveWarning})
	}
	// Find a results file that cannot be written now, not after the
	// minutes a disk search can take.
	if saveFile != "" {
		if err := results.CheckWritable(saveFile); err != nil {
			fmt.Fprintf(os.Stderr, "error: cannot write to %s: %v\n", saveFile, err)
			return 2
		}
	}
	securityPolicy := policy.Default(list.All())
	if *policyFile != "" {
		var err error
		securityPolicy, err = policy.Load(*policyFile, list.All())
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
		printPolicyWarnings(securityPolicy)
	}

	// The same machine identity as the results file uses, so the report
	// and the saved record agree.
	origin := results.ThisMachine(*machine)
	report := hostscan.Scan(hostscan.Options{
		Policy:          securityPolicy,
		MachineName:     *machine,
		MachineID:       origin.ID,
		MachineIDSource: origin.IDSource,
		SearchPaths:     searchPaths,
		SkipPaths:       skipPaths,
		IncludeCaches:   *includeCaches,
		ProbeServices:   *probeServices,
	})

	exitCode := 0
	err = writeHost(os.Stdout, report, format, *compact)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		exitCode = 1
	}
	if err := save(saveFile, results.NewHostRecord(report, origin, *site)); err != nil {
		exitCode = 1
	}
	return exitCode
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
