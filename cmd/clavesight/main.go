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
// netCommand, here, is the network scan's starting point: netflags.go reads
// its command line, netmodes.go runs each mode, and the rest of this file
// prints the reports. The protocols are in protocols/, the scanning in scanner/,
// listening mode in listener/, the saved history in results/ and the
// readiness report in estate/. docs/README.md lists every option, with
// examples.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"github.com/clavesight/clavesight/internal/subject/list"
	"io"
	"net"
	"os"
	"os/signal"
	"sync/atomic"

	"github.com/clavesight/clavesight/internal/data/estate"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/render/cbom"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/scan/host/hostscan"
	"github.com/clavesight/clavesight/internal/scan/listener"
	"github.com/clavesight/clavesight/internal/scan/scanner"
	"github.com/clavesight/clavesight/internal/util/version"
	"github.com/clavesight/clavesight/internal/util/wording"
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

// netCommand runs the network scan (clavesight net). args are the
// command-line arguments after "net" (or all of them, if "net" was left
// out). It reads them (netflags.go) and hands over to the one mode asked
// for (netmodes.go). The order of the checks decides which mistake is
// reported when a command line has two.
func netCommand(args []string) {
	o := parseNetFlags(args)

	// -write-policy needs no host: just print the built-in policy.
	if o.writePolicy {
		os.Stdout.Write(policy.DefaultJSON())
		return
	}

	// Load the security policy before scanning, so a mistake in the file
	// is reported straight away.
	securityPolicy := loadPolicy(o.policyFile)

	// -check-policy: no scanning, just see which rules of the file are used.
	if o.checkPolicy != "" {
		runCheckPolicy(o, securityPolicy)
		return
	}

	// Mistakes in the flags that the modes below share.
	o.checkChoices()

	// -from: no scanning, just report on a results file.
	if o.fromFile != "" {
		runFromResults(o, securityPolicy)
		return
	}

	// Find a results file that cannot be written now, not after a scan.
	if err := o.save.check(); err != nil {
		usageError(err)
	}

	// Which machine is doing the scan, for the results file.
	origin := results.ThisMachine(o.machine)

	// Listening mode: report on clients instead of scanning a server.
	if o.listenAddress != "" {
		runListen(o, securityPolicy, origin)
		return
	}

	runScans(o, securityPolicy, origin)
}

// printCombined prints several reports (servers or clients) as one web
// page (format html) or one Markdown document (format markdown), starting
// with an overview table.
func printCombined(parts []output.Part, format string) error {
	if format == formatHTML {
		return output.WriteCombinedHTML(list.All(), os.Stdout, parts)
	}
	return output.WriteCombinedMarkdown(list.All(), os.Stdout, parts)
}

// printServerReport prints one server report in the chosen format: text,
// json, cbom, markdown or html.
func printServerReport(report *netreport.Server, format string, compact bool) error {
	return writeServer(os.Stdout, report, format, compact)
}

// printFromResults reports on the newest results in a results file: the
// post-quantum readiness report (format text, html, csv, markdown or json), or one
// environment-wide CBOM (format cbom). site, if given, keeps only the
// results of that site. one, if given, is the name of a single server,
// client or machine to give in full instead (see printNamedResults).
func printFromResults(path, site, one, format string, compact bool, securityPolicy *policy.Policy) error {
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
		if len(warnings) > 0 {
			return fmt.Errorf("%s has no results this version can read: see the warnings above", path)
		}
		return fmt.Errorf("%s has no results in it", path)
	}
	fmt.Fprintf(os.Stderr, "%s: %s; newest results for %s, %s and %s",
		path, wording.Count(len(records), "record"), wording.Count(len(servers), "server"),
		wording.Count(len(clients), "client"), wording.Count(len(hosts), "host"))
	if len(failed) > 0 {
		fmt.Fprintf(os.Stderr, "; %s whose latest scan failed", wording.Count(len(failed), "target"))
	}
	fmt.Fprintln(os.Stderr, ".")
	if one != "" {
		return printNamedResults(os.Stdout, servers, clients, hosts, one, format, compact, securityPolicy)
	}
	return writeFromResults(os.Stdout, servers, clients, hosts, failed, path, format, compact, securityPolicy)
}

// printNamedResults writes the full report of each server, client or machine
// called name, from the newest records, in the format a scan of it would use
// (text, json, markdown, html or cbom). Each record is judged first, like
// every record read, so a report is the one a scan with this policy would
// have printed.
//
// Several matches are printed one after another (json: one document each).
// Markdown and HTML make them one page with an overview, and cbom one CBOM of
// them all, as two pages or CBOMs end to end would not be a valid file.
func printNamedResults(w io.Writer, servers, clients, hosts []results.Record, name, format string, compact bool, securityPolicy *policy.Policy) error {
	matches, err := results.FindAll(servers, clients, hosts, name)
	if err != nil {
		return err
	}
	servers, clients, hosts = nil, nil, nil
	for _, record := range matches {
		switch record.Kind {
		case results.KindServer:
			servers = append(servers, record)
		case results.KindClient:
			clients = append(clients, record)
		default:
			hosts = append(hosts, record)
		}
	}
	// Judge just these records, with the same function as the whole file.
	judgeRecords(servers, clients, hosts, securityPolicy)

	if len(matches) > 1 {
		switch format {
		case formatCBOM:
			return writeJSON(w, cbom.BuildEnvironment(list.All(), servers, clients, hosts, nil, name), compact)
		case formatHTML, formatMarkdown:
			if len(hosts) > 0 {
				return fmt.Errorf("%q names %d results, including a machine, which cannot share a page: use -report text, or narrow the choice with -site or a fuller name", name, len(matches))
			}
			var parts []output.Part
			for _, record := range matches {
				parts = append(parts, output.Part{Server: record.Server, Client: record.Client})
			}
			if format == formatHTML {
				return output.WriteCombinedHTML(list.All(), w, parts)
			}
			return output.WriteCombinedMarkdown(list.All(), w, parts)
		}
	}
	for i, record := range matches {
		if i > 0 && format != formatJSON {
			fmt.Fprintln(w) // a blank line between text reports
		}
		switch record.Kind {
		case results.KindServer:
			err = writeServer(w, record.Server, format, compact)
		case results.KindClient:
			err = writeClient(w, record.Client, format, compact)
		default:
			err = writeHost(w, record.Host, format, compact)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// writeServer, writeClient and writeHost write one report in the chosen
// format, as a scan prints it (formats text, json, markdown, html, cbom).
func writeServer(w io.Writer, report *netreport.Server, format string, compact bool) error {
	switch format {
	case formatJSON:
		return writeJSON(w, report, compact)
	case formatCBOM:
		return writeJSON(w, cbom.Build(list.All(), report), compact)
	case formatMarkdown:
		return output.WriteMarkdown(list.All(), w, report)
	case formatHTML:
		return output.WriteHTML(list.All(), w, report)
	}
	return output.WriteText(list.All(), w, report)
}

func writeClient(w io.Writer, report *netreport.Client, format string, compact bool) error {
	switch format {
	case formatJSON:
		return writeJSON(w, report, compact)
	case formatCBOM:
		return writeJSON(w, cbom.BuildClient(list.All(), report), compact)
	case formatMarkdown:
		return output.WriteClientMarkdown(list.All(), w, report)
	case formatHTML:
		return output.WriteClientHTML(list.All(), w, report)
	}
	return output.WriteClientText(list.All(), w, report)
}

func writeHost(w io.Writer, report *hostreport.Report, format string, compact bool) error {
	switch format {
	case formatJSON:
		return writeJSON(w, report, compact)
	case formatCBOM:
		return writeJSON(w, cbom.BuildHost(list.All(), report), compact)
	case formatMarkdown:
		return output.WriteHostMarkdown(list.All(), w, report)
	case formatHTML:
		return output.WriteHostHTML(list.All(), w, report)
	}
	return output.WriteHostText(list.All(), w, report)
}

// judgeRecords judges every record read from a results file with the
// policy. A record holds facts only, so this is where its verdicts (and a
// machine's post-quantum readiness, by this version's rules) are worked
// out, the same judging a scan does when it is done. -from and
// -check-policy both read records through it, so they cannot disagree.
func judgeRecords(servers, clients, hosts []results.Record, pol *policy.Policy) {
	for _, record := range servers {
		scanner.Judge(record.Server, pol)
	}
	for _, record := range clients {
		listener.Judge(record.Client, pol)
	}
	for _, record := range hosts {
		hostscan.AssessSaved(record.Host)
		record.Host.Verdicts = pol.JudgeHost(record.Host)
	}
}

// writeFromResults writes what printFromResults prints, from the newest
// records (as results.Latest picks them) to w. source names where they came
// from, for the report.
func writeFromResults(w io.Writer, servers, clients, hosts []results.Record, failed []string, source, format string, compact bool, securityPolicy *policy.Policy) error {
	judgeRecords(servers, clients, hosts, securityPolicy)
	if format == formatCBOM {
		return writeJSON(w, cbom.BuildEnvironment(list.All(), servers, clients, hosts, failed, source), compact)
	}
	report := estate.Build(list.All(), servers, clients, hosts, failed, source)
	switch format {
	case formatHTML:
		return output.WriteReadinessHTML(w, report)
	case formatCSV:
		return output.WriteReadinessCSV(w, report)
	case formatMarkdown:
		return output.WriteReadinessMarkdown(list.All(), w, report)
	case formatJSON:
		return writeJSON(w, report, compact)
	}
	return output.WriteReadinessText(list.All(), w, report)
}

// listen runs listening mode: it waits for clients on address and prints
// a report (or, without -report, a summary line) on each one as soon as
// it is ready, in the chosen format, and saves each to dest. With
// -report json or cbom each client gets its own JSON document; with -compact
// that is one line per client (JSON Lines). With html or markdown and
// more than one client (-count other than 1), the reports are kept and
// printed together as one page or document when the last client is done,
// or when Ctrl-C is pressed. The protocol and count have already been
// checked by runListen.
func listen(address string, options listener.Options, format string, compact, wantReport bool, dest destination, origin results.Origin, site string) error {
	// Say what is happening on stderr, so it stays out of the report.
	waitingFor := "until stopped with Ctrl-C"
	if options.Count > 0 {
		waitingFor = "for " + wording.Count(options.Count, "client")
	}
	combine := wantReport && options.Count != 1 && (format == formatHTML || format == formatMarkdown)
	var parts []output.Part

	// Each report is printed as soon as it is ready (or kept, to combine).
	printed := 0
	printReport := func(report *netreport.Client) error {
		printed++
		if err := dest.save(results.NewClientRecord(report, origin, site)); err != nil {
			return err
		}
		if !wantReport {
			name := report.Client.IPAddress + " port " + report.Client.Port.String()
			fmt.Fprintln(dest.messages(), briefLine(name, output.BriefClient(subjectsForBrief, report)))
			return nil
		}
		if combine {
			parts = append(parts, output.Part{Client: report})
			fmt.Fprintf(os.Stderr, "Client %d: %s port %s.\n", printed, report.Client.IPAddress, report.Client.Port.String())
			return nil
		}
		if printed > 1 && format != formatJSON && format != formatCBOM {
			fmt.Println() // a blank line between text reports
		}
		return writeClient(os.Stdout, report, format, compact)
	}

	// Open the socket: some clients (IKE, for VPNs) use UDP; the rest TCP.
	var socket io.Closer
	var serve func() error
	_, port, _ := net.SplitHostPort(address)
	if listener.UsesUDP(options.Protocol, port) {
		udp, err := net.ListenPacket("udp", address)
		if err != nil {
			return err
		}
		socket = udp
		serve = func() error { return listener.ServeUDP(udp, options, printReport) }
		fmt.Fprintf(os.Stderr, "Listening for %s clients on UDP %s %s...\n", listener.ClientsName(options.Protocol, port), udp.LocalAddr(), waitingFor)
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

	// Say where the results are once listening ends.
	notes := dest.messages()
	if wantReport {
		notes = os.Stderr
	}
	if !combine {
		err := serve()
		dest.afterListen(notes, printed)
		return err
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
	defer dest.afterListen(notes, printed)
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
	fmt.Fprintln(os.Stderr, "       clavesight [net] -from results.jsonl          (post-quantum readiness of everything saved; -report cbom for one CBOM)")
	fmt.Fprintln(os.Stderr, "       clavesight host [flags]                       (scan this machine; clavesight host -h for its flags)")
	fmt.Fprintln(os.Stderr, "       clavesight nmap-to-list file.xml > targets.txt   (nmap's output into a list for -targets; scans nothing)")
	fmt.Fprintln(os.Stderr, "       clavesight -version                           (which version this is)")
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "Flags for the network scan (\"net\" may be left out):")
	flag.PrintDefaults()
}
