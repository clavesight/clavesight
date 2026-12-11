package main

// This file runs "clavesight host": a scan of the machine clavesight runs
// on (see package hostscan).
//
//	clavesight host                          text report
//	clavesight host -markdown                Markdown
//	clavesight host -html                    one web page
//	clavesight host -json                    JSON
//	clavesight host -cbom                    CycloneDX CBOM
//	clavesight host -output results.jsonl    also add it to a results file
//	clavesight host -skip-path /srv/share    leave a folder out of the search
//	clavesight host -include-caches          search caches too
//
// The flags it shares with the network scan (-json, -cbom, -markdown, -html, -compact,
// -policy, -output, -site, -machine) mean the same in both.

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/cbom"
	"github.com/clavesight/clavesight/host/hostscan"
	"github.com/clavesight/clavesight/output"
	"github.com/clavesight/clavesight/policy"
	"github.com/clavesight/clavesight/results"
)

// hostCommand runs the host scan with the command-line arguments after
// "host", and returns the exit code: 0 if all went well, 1 if the report
// could not be printed or saved, 2 for a mistake on the command line or
// in the policy file.
func hostCommand(args []string) int {
	flags := flag.NewFlagSet("clavesight host", flag.ContinueOnError)
	asJSON := flags.Bool("json", false, "print the report as JSON instead of text")
	asCBOM := flags.Bool("cbom", false, "print the report as a CycloneDX 1.6 CBOM (Cryptography Bill of Materials) instead of text")
	asMarkdown := flags.Bool("markdown", false, "print the report as Markdown, for a ticket or a wiki, instead of text")
	asHTML := flags.Bool("html", false, "print the report as one web page instead of text")
	compact := flags.Bool("compact", false, "with -json or -cbom: print the JSON on one line instead of indented")
	policyFile := flags.String("policy", "", "security policy file (JSON) used to classify the results (default: the built-in policy)")
	outputFile := flags.String("output", "", "also add the report to the end of this results file (JSON Lines); build an environment-wide CBOM from it with \"clavesight -from file -cbom\"")
	site := flags.String("site", "", "with -output: the name of the network this machine is in (for example london), saved with the result")
	searchPath := flags.String("search-path", "", "search only these folders for bundled copies and programs, separated by commas (for example /opt,/srv), instead of the whole machine")
	skipPath := flags.String("skip-path", "", "do not search these folders, separated by commas (for example a file server's storage area)")
	includeCaches := flags.Bool("include-caches", false, "search caches too (~/.cache, Go's module cache, ~/Library/Caches, Windows temporary folders), which are left out by default")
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
	chosen := 0
	for _, on := range []bool{*asJSON, *asCBOM, *asMarkdown, *asHTML} {
		if on {
			chosen++
		}
	}
	if chosen > 1 {
		fmt.Fprintln(os.Stderr, "error: choose one of -json, -cbom, -markdown and -html, not several")
		return 2
	}
	if err := checkFlagUse(flagUse{given: flagsGiven(flags), json: *asJSON, cbom: *asCBOM}); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	// Find a results file that cannot be written now, not after the
	// minutes a disk search can take.
	if *outputFile != "" {
		if err := results.CheckWritable(*outputFile); err != nil {
			fmt.Fprintf(os.Stderr, "error: cannot write to %s: %v\n", *outputFile, err)
			return 2
		}
	}
	securityPolicy := policy.Default()
	if *policyFile != "" {
		var err error
		securityPolicy, err = policy.Load(*policyFile)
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
	})

	exitCode := 0
	var err error
	switch {
	case *asJSON:
		err = printJSON(report, *compact)
	case *asCBOM:
		err = printJSON(cbom.BuildHost(report), *compact)
	case *asMarkdown:
		err = output.WriteHostMarkdown(os.Stdout, report)
	case *asHTML:
		err = output.WriteHostHTML(os.Stdout, report)
	default:
		err = output.WriteHostText(os.Stdout, report)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		exitCode = 1
	}
	if err := save(*outputFile, results.NewHostRecord(report, origin, *site)); err != nil {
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
