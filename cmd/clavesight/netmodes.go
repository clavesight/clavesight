package main

// The network scan's modes, one function each: checking a policy file,
// reporting on a results file, listening for clients and scanning servers.
// netCommand (main.go) chooses which runs.

import (
	"fmt"
	"github.com/clavesight/clavesight/internal/subject/list"
	"os"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/scan/listener"
	"github.com/clavesight/clavesight/internal/scan/scanner"
	"github.com/clavesight/clavesight/internal/subject/openvpn"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// failed reports a problem that is not a mistake on the command line and
// stops the program with exit code 1.
func failed(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

// loadPolicy gives the policy to classify with: the file named by -policy,
// or the built-in one if none was.
func loadPolicy(path string) *policy.Policy {
	if path == "" {
		return policy.Default(list.All())
	}
	loaded, err := policy.Load(path, list.All())
	if err != nil {
		usageError(err)
	}
	printPolicyWarnings(loaded)
	return loaded
}

// runCheckPolicy is -check-policy: which rules of a policy file decided
// something for the results in a file.
func runCheckPolicy(o *netOptions, securityPolicy *policy.Policy) {
	if o.policyFile == "" || len(o.args) > 0 || o.targetsFile != "" || o.listenAddress != "" || o.saveFile != "" ||
		o.fromFile != "" || o.formatTyped != "" {
		usageError("-check-policy needs -policy (the file to check), may use -site, and nothing to scan")
	}
	if err := checkPolicyUse(o.checkPolicy, o.site, securityPolicy); err != nil {
		failed(err)
	}
}

// runFromResults is -from: the readiness report (text, or -format html, csv,
// markdown or json), or one CBOM (-format cbom), of a results file.
func runFromResults(o *netOptions, securityPolicy *policy.Policy) {
	if len(o.args) > 0 || o.targetsFile != "" || o.listenAddress != "" || o.saveFile != "" {
		usageError("-from reports on a results file: give it nothing to scan, and no -save")
	}
	if o.reportOne != "" && o.format == formatCSV {
		usageError("-target gives one full report, which cannot be CSV; use another -format")
	}
	if err := printFromResults(o.fromFile, o.site, o.reportOne, o.format, o.compact, securityPolicy); err != nil {
		failed(err)
	}
}

// runListen is -listen: report on the clients that connect.
func runListen(o *netOptions, securityPolicy *policy.Policy, origin results.Origin) {
	if len(o.args) > 0 || o.serverName != "" || o.followRedirects || o.redirectCheck != "auto" || o.quicCheck != "on" || o.targetsFile != "" {
		usageError("with -listen, give no host or port to scan, and no -sni, -follow-redirects, -redirect-check, -quic-check or -targets")
	}
	// Check the protocol and count before taking the port, so a mistake is
	// reported straight away.
	if !slices.Contains(listener.AllProtocols(), o.protocol) {
		usageError("with -listen, -protocol must be one of: " + strings.Join(listener.AllProtocols(), ", "))
	}
	if o.count < 0 {
		usageError("-count cannot be negative")
	}
	err := listen(o.listenAddress, listener.Options{
		Protocol: o.protocol,
		Count:    o.count,
		Timeout:  o.timeout,
		Policy:   securityPolicy,
	}, o.format, o.compact, o.saveFile, origin, o.site)
	if err != nil {
		failed(err)
	}
}

// sharedScanOptions are the settings every server is scanned with (a line of
// -targets may change some of them).
func sharedScanOptions(o *netOptions, securityPolicy *policy.Policy) scanner.Options {
	var openVPNKey *openvpn.Key
	if o.openVPNKeyFile != "" {
		key, err := openvpn.LoadKey(o.openVPNKeyFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: -openvpn-key:", err)
			os.Exit(2)
		}
		openVPNKey = key
	}
	return scanner.Options{
		Protocol:   o.protocol,
		ServerName: o.serverName,
		Timeout:    o.timeout,
		Policy:     securityPolicy,

		FollowRedirects: o.followRedirects,
		RedirectCheck:   o.redirectCheck,
		QUICCheck:       o.quicCheck,
		OpenVPNKey:      openVPNKey,
	}
}

// chooseTargets gives the servers to scan, a list from a file or the one on
// the command line, and how many to scan at once.
func chooseTargets(o *netOptions) ([]target, int) {
	if o.targetsFile == "" {
		host, port, err := hostAndPort(o.args)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			printUsage()
			os.Exit(2)
		}
		return []target{{Host: host, Port: port}}, 1
	}
	if len(o.args) > 0 {
		usageError("give either -targets or a host and port, not both")
	}
	if o.parallel < 1 {
		usageError("-parallel must be at least 1")
	}
	targets, err := readTargets(o.targetsFile)
	if err != nil {
		usageError(err)
	}
	fmt.Fprintf(os.Stderr, "Scanning %s, %d at a time...\n", wording.Count(len(targets), "target"), o.parallel)
	return targets, o.parallel
}

// runScans scans one server, or every server in a list.
func runScans(o *netOptions, securityPolicy *policy.Policy, origin results.Origin) {
	options := sharedScanOptions(o, securityPolicy)
	targets, parallel := chooseTargets(o)
	format := o.format

	// With -format html or markdown, several targets make one page (or
	// document): the reports are kept in parts, in the list's order, and
	// written when every scan has finished.
	combine := len(targets) > 1 && (format == formatHTML || format == formatMarkdown)
	parts := make([]output.Part, len(targets))

	// Run the scans. Each report is printed (and saved, with -save) as
	// soon as it is ready; a target that fails does not stop the others.
	printed, failures, finished := 0, 0, 0
	scanTargets(targets, options, parallel, func(place int, t target, report *netreport.Server, scanErr error) {
		finished++
		targetSite := o.site
		if t.Site != "" {
			targetSite = t.Site
		}
		if scanErr != nil {
			failures++
			fmt.Fprintf(os.Stderr, "error: %s: %v\n", targetName(t), scanErr)
			parts[place] = output.Part{Name: targetName(t), Failure: scanErr.Error()}
			if err := save(o.saveFile, results.NewErrorRecord(t.Host, t.Port, scanErr, origin, targetSite)); err != nil {
				failures++
			}
			return
		}
		printed++
		if err := save(o.saveFile, results.NewServerRecord(report, origin, targetSite)); err != nil {
			failures++
		}
		if combine {
			parts[place] = output.Part{Server: report}
			fmt.Fprintf(os.Stderr, "Scanned %s (%d of %d).\n", targetName(t), finished, len(targets))
			return
		}
		if printed > 1 && format != formatJSON && format != formatCBOM {
			fmt.Println() // a blank line between text reports
		}
		if err := printServerReport(report, format, o.compact); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			failures++
		}
	})

	if combine {
		if err := printCombined(parts, format); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			failures++
		}
	}

	if len(targets) > 1 {
		fmt.Fprintf(os.Stderr, "Finished: %d scanned, %d failed.\n", printed, len(targets)-printed)
	}
	if failures > 0 {
		os.Exit(1)
	}
}
