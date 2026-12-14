// Command clavesight reports on the asymmetric (public key) cryptography of
// servers, clients and machines, above all to find systems that will not be
// ready for post-quantum cryptography. Output is text, JSON or a CycloneDX
// CBOM.
//
// It has two kinds of scan, and one helper:
//
//	clavesight net ...    scan a server over the network, wait for clients
//	                      (-listen), scan a list (-targets), or report on a
//	                      results file (-from)
//	clavesight host ...   scan the machine clavesight runs on (hostcmd.go)
//	clavesight nmap-to-list file.xml
//	                      turn nmap's output into a list of targets for
//	                      -targets (nmapcmd.go); scans nothing
//	clavesight -version   print the version (the version package) and stop
//
// "net" is the default: "clavesight example.com 443" is the same as
// "clavesight net example.com 443". (To scan a server that is really
// called "host" or "net", write "clavesight net host 443".)
//
// This file reads the network scan's command line (netCommand) and prints
// its reports. The protocols are in protocols/, the scanning in scanner/,
// listening mode in listener/, the saved history in results/ and the
// readiness report in estate/. docs/README.md lists every option, with
// examples.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"time"

	"github.com/clavesight/clavesight/cbom"
	"github.com/clavesight/clavesight/estate"
	"github.com/clavesight/clavesight/listener"
	"github.com/clavesight/clavesight/output"
	"github.com/clavesight/clavesight/policy"
	"github.com/clavesight/clavesight/protocols/openvpn"
	"github.com/clavesight/clavesight/results"
	"github.com/clavesight/clavesight/scanner"
	"github.com/clavesight/clavesight/version"
	"github.com/clavesight/clavesight/wording"
)

// main picks the kind of scan from the first word on the command line,
// and hands the rest to it.
func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "-version", "--version", "version":
			// Only when it is the first word, as "clavesight -version".
			fmt.Println(version.Full())
			return
		case "host":
			os.Exit(hostCommand(args[1:]))
		case "nmap-to-list":
			os.Exit(nmapToListCommand(args[1:]))
		case "net":
			args = args[1:]
		}
	}
	netCommand(args)
}

// netCommand runs the network scan (clavesight net): servers, a list of
// targets, listening mode, or a results file turned into a CBOM. args are
// the command-line arguments after "net" (or all of them, if "net" was
// left out).
func netCommand(args []string) {
	// Command line flags.
	timeout := flag.Duration("timeout", 5*time.Second, "how long to wait for each connection and reply")
	serverName := flag.String("sni", "", "TLS only: host name to send to the server, and the domain for XMPP (default: the host given, unless it is an IP address)")
	protocol := flag.String("protocol", scanner.ProtocolAuto, "protocol to scan: "+strings.Join(scanner.AllProtocols(), ", ")+
		"; with -listen: "+strings.Join(listener.AllProtocols(), ", "))
	asJSON := flag.Bool("json", false, "print the report as JSON instead of text")
	asCBOM := flag.Bool("cbom", false, "print the report as a CycloneDX 1.7 CBOM (Cryptography Bill of Materials) instead of text")
	asHTML := flag.Bool("html", false, "print the report as one web page: with -from the post-quantum readiness report, otherwise the scan report (one report only)")
	asCSV := flag.Bool("csv", false, "with -from: print the post-quantum readiness report as CSV, for a spreadsheet")
	asMarkdown := flag.Bool("markdown", false, "print the report as Markdown, for a ticket or a wiki: with -from the post-quantum readiness report, otherwise the scan report")
	compact := flag.Bool("compact", false, "with -json or -cbom: print the JSON on one line instead of indented")
	policyFile := flag.String("policy", "", "security policy file (JSON) used to classify the results (default: the built-in policy)")
	writePolicy := flag.Bool("write-policy", false, "print the built-in security policy, as a starting point for your own, and exit")
	listenAddress := flag.String("listen", "", "listening mode: wait for clients (TLS, SSH, STARTTLS or IKE) on this address (for example :8443) and report what each offers, instead of scanning a server")
	openVPNKeyFile := flag.String("openvpn-key", "", "OpenVPN only: the server's tls-auth or tls-crypt key file, without which such a server does not answer")
	followRedirects := flag.Bool("follow-redirects", false, "TLS only: if the server redirects HTTPS visitors to another server in the same domain, scan that server too (up to 3 redirects)")
	redirectCheck := flag.String("redirect-check", "auto", "TLS only: make the web request that finds HTTPS redirects: auto (on usual web ports such as 443 and 8443 only), on (every port) or off (never)")
	quicCheck := flag.String("quic-check", "on", "TLS only: if the web request finds that the server advertises HTTP/3, scan its QUIC service too: on or off (another server named in the advert is scanned only with -follow-redirects, within the same domain)")
	count := flag.Int("count", 1, "with -listen: how many clients to report on before stopping (0: until stopped with Ctrl-C)")
	targetsFile := flag.String("targets", "", "scan every target listed in this file, one per line (\"host port\" or \"host:port\", optionally followed by settings such as protocol=..., sni=..., site=..., openvpn-key=..., timeout=..., redirect-check=... and quic-check=...); \"-\" reads standard input. To scan what nmap found, first turn its XML output into a list with: clavesight nmap-to-list scan.xml")
	parallel := flag.Int("parallel", 4, "with -targets: how many servers to scan at the same time")
	outputFile := flag.String("output", "", "also add each report to the end of this results file (JSON Lines), keeping a history of every scan; report on it with -from")
	fromFile := flag.String("from", "", "instead of scanning, read a results file written with -output and report on the newest result for each server, client and host: the post-quantum readiness report (text, or -html, -csv, -json), or with -cbom one environment-wide CBOM")
	checkPolicy := flag.String("check-policy", "", "with -policy: classify the results in this file (written with -output) again with the policy file and list the rules in it that decided nothing, such as misspelt names")
	site := flag.String("site", "", "with -output: the name of the network being scanned, or for -listen the network its clients are in (for example london), saved with each result so the same private address at two sites counts as two servers or clients; with -from: report on this site only")
	machine := flag.String("machine", "", "with -output: the name to save as the machine doing the scan, instead of its host name and detected machine ID (for cloned virtual machines, which can share an ID)")
	flag.Usage = printUsage
	flag.CommandLine.Parse(args) // on a mistake, this prints the usage and stops the program

	// -write-policy needs no host: just print the built-in policy.
	if *writePolicy {
		os.Stdout.Write(policy.DefaultJSON())
		return
	}

	// Load the security policy before scanning, so a mistake in the file
	// is reported straight away.
	var err error
	securityPolicy := policy.Default()
	if *policyFile != "" {
		securityPolicy, err = policy.Load(*policyFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		printPolicyWarnings(securityPolicy)
	}

	// -check-policy: no scanning, just see which rules of the file are used.
	if *checkPolicy != "" {
		if *policyFile == "" || flag.NArg() > 0 || *targetsFile != "" || *listenAddress != "" || *outputFile != "" ||
			*fromFile != "" || *asJSON || *asCBOM || *asHTML || *asCSV || *asMarkdown {
			fmt.Fprintln(os.Stderr, "error: -check-policy needs -policy (the file to check), may use -site, and nothing to scan")
			os.Exit(2)
		}
		if err := checkPolicyUse(*checkPolicy, *site, securityPolicy); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}

	switch *redirectCheck {
	case scanner.RedirectAuto, scanner.RedirectOn, scanner.RedirectOff:
	default:
		fmt.Fprintf(os.Stderr, "error: -redirect-check must be auto, on or off, not %q\n", *redirectCheck)
		os.Exit(2)
	}
	switch *quicCheck {
	case scanner.QUICCheckOn, scanner.QUICCheckOff:
	default:
		fmt.Fprintf(os.Stderr, "error: -quic-check must be on or off, not %q\n", *quicCheck)
		os.Exit(2)
	}

	if *fromFile == "" {
		chosen := 0
		for _, on := range []bool{*asJSON, *asCBOM, *asMarkdown, *asHTML} {
			if on {
				chosen++
			}
		}
		if chosen > 1 {
			fmt.Fprintln(os.Stderr, "error: choose one of -json, -cbom, -markdown and -html, not several")
			os.Exit(2)
		}
	}
	// How scan reports are printed: text, json, cbom, markdown or html.
	// (With -from the readiness report has its own choice, below.)
	format := "text"
	switch {
	case *asJSON:
		format = "json"
	case *asCBOM:
		format = "cbom"
	case *asMarkdown:
		format = "markdown"
	case *asHTML:
		format = "html"
	}
	if err := checkFlagUse(flagUse{
		given:  flagsGiven(flag.CommandLine),
		json:   *asJSON,
		cbom:   *asCBOM,
		listen: *listenAddress != "",
		target: *targetsFile != "",
	}); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}

	// -from: no scanning, just report on a results file: the readiness
	// report (text, or -html, -csv, -markdown, -json), or one CBOM (-cbom).
	if *asCSV && *fromFile == "" {
		fmt.Fprintln(os.Stderr, "error: -csv is used with -from")
		os.Exit(2)
	}
	if *fromFile != "" {
		formats := 0
		for _, chosen := range []bool{*asJSON, *asCBOM, *asHTML, *asCSV, *asMarkdown} {
			if chosen {
				formats++
			}
		}
		if formats > 1 || flag.NArg() > 0 || *targetsFile != "" || *listenAddress != "" || *outputFile != "" {
			fmt.Fprintln(os.Stderr, "error: use -from with at most one of -cbom, -html, -csv, -markdown and -json, and nothing to scan")
			os.Exit(2)
		}
		format := "text"
		switch {
		case *asCBOM:
			format = "cbom"
		case *asHTML:
			format = "html"
		case *asCSV:
			format = "csv"
		case *asMarkdown:
			format = "markdown"
		case *asJSON:
			format = "json"
		}
		if err := printFromResults(*fromFile, *site, format, *compact); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}

	// Find a results file that cannot be written now, not after a scan.
	if *outputFile != "" {
		if err := results.CheckWritable(*outputFile); err != nil {
			fmt.Fprintf(os.Stderr, "error: cannot write to %s: %v\n", *outputFile, err)
			os.Exit(2)
		}
	}

	// Which machine is doing the scan, for the results file.
	origin := results.ThisMachine(*machine)

	// Listening mode: report on clients instead of scanning a server.
	if *listenAddress != "" {
		if len(flag.Args()) > 0 || *serverName != "" || *followRedirects || *redirectCheck != "auto" || *quicCheck != "on" || *targetsFile != "" {
			fmt.Fprintln(os.Stderr, "error: with -listen, give no host or port to scan, and no -sni, -follow-redirects, -redirect-check, -quic-check or -targets")
			os.Exit(2)
		}
		// Check the protocol and count before taking the port, so a
		// mistake is reported straight away.
		known := false
		for _, name := range listener.AllProtocols() {
			known = known || name == *protocol
		}
		if !known {
			fmt.Fprintf(os.Stderr, "error: with -listen, -protocol must be one of: %s\n", strings.Join(listener.AllProtocols(), ", "))
			os.Exit(2)
		}
		if *count < 0 {
			fmt.Fprintln(os.Stderr, "error: -count cannot be negative")
			os.Exit(2)
		}
		err = listen(*listenAddress, listener.Options{
			Protocol: *protocol,
			Count:    *count,
			Timeout:  *timeout,
			Policy:   securityPolicy,
		}, format, *compact, *outputFile, origin, *site)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}

	// The settings shared by every scan.
	var openVPNKey *openvpn.Key
	if *openVPNKeyFile != "" {
		openVPNKey, err = openvpn.LoadKey(*openVPNKeyFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: -openvpn-key:", err)
			os.Exit(2)
		}
	}
	options := scanner.Options{
		Protocol:   *protocol,
		ServerName: *serverName,
		Timeout:    *timeout,
		Policy:     securityPolicy,

		FollowRedirects: *followRedirects,
		RedirectCheck:   *redirectCheck,
		QUICCheck:       *quicCheck,
		OpenVPNKey:      openVPNKey,
	}

	// The targets: a list from a file, or one from the command line.
	var targets []target
	if *targetsFile != "" {
		if len(flag.Args()) > 0 {
			fmt.Fprintln(os.Stderr, "error: give either -targets or a host and port, not both")
			os.Exit(2)
		}
		if *parallel < 1 {
			fmt.Fprintln(os.Stderr, "error: -parallel must be at least 1")
			os.Exit(2)
		}
		targets, err = readTargets(*targetsFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "Scanning %s, %d at a time...\n", wording.Count(len(targets), "target"), *parallel)
	} else {
		host, port, err := hostAndPort(flag.Args())
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			printUsage()
			os.Exit(2)
		}
		targets = []target{{Host: host, Port: port}}
		*parallel = 1
	}

	// With -html or -markdown, several targets make one page (or
	// document): the reports are kept in parts, in the list's order, and
	// written when every scan has finished.
	combine := len(targets) > 1 && (format == "html" || format == "markdown")
	parts := make([]output.Part, len(targets))

	// Run the scans. Each report is printed (and saved, with -output) as
	// soon as it is ready; a target that fails does not stop the others.
	printed, failures, finished := 0, 0, 0
	scanTargets(targets, options, *parallel, func(place int, t target, report *scanner.Report, scanErr error) {
		finished++
		targetSite := *site
		if t.Site != "" {
			targetSite = t.Site
		}
		if scanErr != nil {
			failures++
			fmt.Fprintf(os.Stderr, "error: %s: %v\n", targetName(t), scanErr)
			parts[place] = output.Part{Name: targetName(t), Failure: scanErr.Error()}
			if err := save(*outputFile, results.NewErrorRecord(t.Host, t.Port, scanErr, origin, targetSite)); err != nil {
				failures++
			}
			return
		}
		printed++
		if err := save(*outputFile, results.NewServerRecord(report, origin, targetSite)); err != nil {
			failures++
		}
		if combine {
			parts[place] = output.Part{Server: report}
			fmt.Fprintf(os.Stderr, "Scanned %s (%d of %d).\n", targetName(t), finished, len(targets))
			return
		}
		if printed > 1 && format != "json" && format != "cbom" {
			fmt.Println() // a blank line between text reports
		}
		if err := printServerReport(report, format, *compact); err != nil {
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

// printCombined prints several reports (servers or clients) as one web
// page (format html) or one Markdown document (format markdown), starting
// with an overview table.
func printCombined(parts []output.Part, format string) error {
	if format == "html" {
		return output.WriteCombinedHTML(os.Stdout, parts)
	}
	return output.WriteCombinedMarkdown(os.Stdout, parts)
}

// printServerReport prints one server report in the chosen format: text,
// json, cbom, markdown or html.
func printServerReport(report *scanner.Report, format string, compact bool) error {
	switch format {
	case "json":
		return printJSON(report, compact)
	case "cbom":
		return printJSON(cbom.Build(report), compact)
	case "markdown":
		return output.WriteMarkdown(os.Stdout, report)
	case "html":
		return output.WriteHTML(os.Stdout, report)
	}
	return output.WriteText(os.Stdout, report)
}

// save adds a record to the results file, if -output was given. A failure
// is reported straight away, because results would otherwise be lost.
func save(path string, record results.Record) error {
	if path == "" {
		return nil
	}
	err := results.Append(path, record)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: could not save to %s: %v\n", path, err)
	}
	return err
}

// printFromResults reports on the newest results in a results file: the
// post-quantum readiness report (format text, html, csv, markdown or json), or one
// environment-wide CBOM (format cbom). site, if given, keeps only the
// results of that site.
func printFromResults(path, site, format string, compact bool) error {
	records, warnings, err := results.Read(path)
	for _, warning := range warnings {
		fmt.Fprintln(os.Stderr, "warning:", warning)
	}
	if err != nil {
		return err
	}
	if site != "" {
		records = results.BySite(records, site)
		path += " (site " + site + ")"
	}
	servers, clients, hosts, failed := results.Latest(records)
	if len(servers) == 0 && len(clients) == 0 && len(hosts) == 0 && len(failed) == 0 {
		return fmt.Errorf("%s has no results in it", path)
	}
	fmt.Fprintf(os.Stderr, "%s: %s; newest results for %s, %s and %s",
		path, wording.Count(len(records), "record"), wording.Count(len(servers), "server"),
		wording.Count(len(clients), "client"), wording.Count(len(hosts), "host"))
	if len(failed) > 0 {
		fmt.Fprintf(os.Stderr, "; %s whose latest scan failed", wording.Count(len(failed), "target"))
	}
	fmt.Fprintln(os.Stderr, ".")
	return writeFromResults(os.Stdout, servers, clients, hosts, failed, path, format, compact)
}

// writeFromResults writes what printFromResults prints, from the newest
// records (as results.Latest picks them) to w. source names where they came
// from, for the report.
func writeFromResults(w io.Writer, servers, clients, hosts []results.Record, failed []string, source, format string, compact bool) error {
	if format == "cbom" {
		return writeJSON(w, cbom.BuildEnvironment(servers, clients, hosts, failed, source), compact)
	}
	report := estate.Build(servers, clients, hosts, failed, source)
	switch format {
	case "html":
		return output.WriteReadinessHTML(w, report)
	case "csv":
		return output.WriteReadinessCSV(w, report)
	case "markdown":
		return output.WriteReadinessMarkdown(w, report)
	case "json":
		return writeJSON(w, report, compact)
	}
	return output.WriteReadinessText(w, report)
}

// listen runs listening mode: it waits for clients on address and prints
// a report on each one as soon as it is ready, in the chosen format. With
// -json or -cbom each client gets its own JSON document; with -compact
// that is one line per client (JSON Lines). With -html or -markdown and
// more than one client (-count other than 1), the reports are kept and
// printed together as one page or document when the last client is done,
// or when Ctrl-C is pressed. The protocol and count have already been
// checked by netCommand.
func listen(address string, options listener.Options, format string, compact bool, outputFile string, origin results.Origin, site string) error {
	// Say what is happening on stderr, so it stays out of the report.
	waitingFor := "until stopped with Ctrl-C"
	if options.Count > 0 {
		waitingFor = "for " + wording.Count(options.Count, "client")
	}
	combine := options.Count != 1 && (format == "html" || format == "markdown")
	var parts []output.Part

	// Each report is printed as soon as it is ready (or kept, to combine).
	printed := 0
	printReport := func(report *listener.Report) error {
		printed++
		if err := save(outputFile, results.NewClientRecord(report, origin, site)); err != nil {
			return err
		}
		if combine {
			parts = append(parts, output.Part{Client: report})
			fmt.Fprintf(os.Stderr, "Client %d: %s port %s.\n", printed, report.Client.IPAddress, report.Client.Port)
			return nil
		}
		switch format {
		case "json":
			return printJSON(report, compact)
		case "cbom":
			return printJSON(cbom.BuildClient(report), compact)
		}
		if printed > 1 {
			fmt.Println() // a blank line between text reports
		}
		switch format {
		case "markdown":
			return output.WriteClientMarkdown(os.Stdout, report)
		case "html":
			return output.WriteClientHTML(os.Stdout, report)
		}
		return output.WriteClientText(os.Stdout, report)
	}

	// Open the socket: IKE (VPN) clients use UDP; everything else TCP.
	var socket io.Closer
	var serve func() error
	_, port, _ := net.SplitHostPort(address)
	if listener.UsesUDP(options.Protocol, port) {
		udp, err := net.ListenPacket("udp", address)
		if err != nil {
			return err
		}
		socket = udp
		serve = func() error { return listener.ServeIKE(udp, options, printReport) }
		fmt.Fprintf(os.Stderr, "Listening for IKE (VPN) clients on UDP %s %s...\n", udp.LocalAddr(), waitingFor)
	} else {
		tcp, err := net.Listen("tcp", address)
		if err != nil {
			return err
		}
		socket = tcp
		serve = func() error { return listener.Serve(tcp, options, printReport) }
		fmt.Fprintf(os.Stderr, "Listening on %s %s...\n", tcp.Addr(), waitingFor)
	}
	defer socket.Close()

	if !combine {
		return serve()
	}

	// Combining: Ctrl-C stops the wait without ending the program, so the
	// page can still be written with the clients seen so far. Closing the
	// socket makes serve return (with an error, which is then expected).
	var stopped atomic.Bool
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	defer signal.Stop(interrupt)
	go func() {
		<-interrupt
		stopped.Store(true)
		socket.Close()
	}()
	err := serve()
	if stopped.Load() {
		err = nil
		fmt.Fprintln(os.Stderr, "Stopped.")
	}
	if len(parts) == 0 {
		fmt.Fprintln(os.Stderr, "No client connected, so there is nothing to report.")
		return err
	}
	if printErr := printCombined(parts, format); printErr != nil && err == nil {
		err = printErr
	}
	return err
}

// printPolicyWarnings prints anything in the policy file that is probably
// a mistake (such as a misspelt primitive), on standard error so it stays
// out of the report. The scan goes ahead.
func printPolicyWarnings(p *policy.Policy) {
	for _, warning := range p.Warnings {
		fmt.Fprintln(os.Stderr, "warning:", warning)
	}
}

// printJSON prints the report (or CBOM) as JSON, indented unless compact
// is true.
func printJSON(report any, compact bool) error {
	return writeJSON(os.Stdout, report, compact)
}

// writeJSON is printJSON, writing to w.
func writeJSON(w io.Writer, report any, compact bool) error {
	encoder := json.NewEncoder(w)
	if !compact {
		encoder.SetIndent("", "  ")
	}
	return encoder.Encode(report)
}

// hostAndPort works out the host and port from the command line, which may
// be given as "host port" or "host:port".
func hostAndPort(args []string) (string, string, error) {
	switch len(args) {
	case 1:
		host, port, err := net.SplitHostPort(args[0])
		if err != nil {
			return "", "", fmt.Errorf("could not read %q as host:port", args[0])
		}
		return host, port, nil
	case 2:
		return args[0], args[1], nil
	}
	return "", "", fmt.Errorf("please give a host and a port")
}

// printUsage explains how to run the network scan (and points to the
// host scan).
func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: clavesight [net] [flags] host port")
	fmt.Fprintln(os.Stderr, "       clavesight [net] [flags] host:port")
	fmt.Fprintln(os.Stderr, "       clavesight [net] [flags] -targets file        (many servers)")
	fmt.Fprintln(os.Stderr, "       clavesight [net] [flags] -listen [address]:port   (report on clients instead)")
	fmt.Fprintln(os.Stderr, "       clavesight [net] -from results.jsonl          (post-quantum readiness of everything saved; -cbom for one CBOM)")
	fmt.Fprintln(os.Stderr, "       clavesight host [flags]                       (scan this machine; clavesight host -h for its flags)")
	fmt.Fprintln(os.Stderr, "       clavesight nmap-to-list file.xml > targets.txt   (nmap's output into a list for -targets; scans nothing)")
	fmt.Fprintln(os.Stderr, "       clavesight -version                           (which version this is)")
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "Flags for the network scan (\"net\" may be left out):")
	flag.PrintDefaults()
}
