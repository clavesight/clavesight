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
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"slices"
	"sync/atomic"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/judge/readiness"
	"github.com/clavesight/clavesight/internal/render/cbom"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/scan/listener"
	"github.com/clavesight/clavesight/internal/scan/machineid"
	"github.com/clavesight/clavesight/internal/subject/list"
	"github.com/clavesight/clavesight/internal/util/version"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// subjects are the checks there are, handed to what judges and draws.
var subjects = list.All()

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
	origin := machineid.ThisMachine(o.machine)

	// Listening mode: report on clients instead of scanning a server.
	if o.listenAddress != "" {
		runListen(o, securityPolicy, origin)
		return
	}

	runScans(o, securityPolicy, origin)
}

// printCombined writes several reports (of servers or clients, as name
// says) as one web page (format html) or one Markdown document (format
// markdown), starting with an overview table.
func printCombined(parts []output.Part, format, name string) error {
	w := newReportWriter(format, name)
	write := output.WriteCombinedMarkdown
	if format == formatHTML {
		write = output.WriteCombinedHTML
	}
	return errors.Join(write(subjects, w, parts), w.Close())
}

// printServerReport prints one server report in the chosen format: text,
// json, cbom, markdown or html.
func printServerReport(report *netreport.Server, format string, compact bool) error {
	w := newReportWriter(format, report.Target.Host+" "+report.Target.Port.String())
	return errors.Join(writeServer(w, report, format, compact), w.Close())
}

// printFromResults reports on the newest results in a results file: the
// post-quantum readiness report (format text, html, csv, markdown or json), or one
// environment-wide CBOM (format cbom). site, if given, keeps only the
// results of that site. one, if given, is the name of a single server,
// client or machine to give in full instead (see printNamedResults). A file
// with a single result is given in full without being asked (see
// onlyResult).
func printFromResults(path, site, one, format string, compact bool, securityPolicy *policy.Policy) error {
	records, warnings, err := results.Read(path)
	for _, warning := range warnings {
		fmt.Fprintln(stderr, "warning:", warning)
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
	fmt.Fprintf(stderr, "%s: %s; newest results for %s, %s and %s",
		path, wording.Count(len(records), "record"), wording.Count(len(servers), "server"),
		wording.Count(len(clients), "client"), wording.Count(len(hosts), "host"))
	if len(failed) > 0 {
		fmt.Fprintf(stderr, "; %s whose latest scan failed", wording.Count(len(failed), "target"))
	}
	fmt.Fprintln(stderr, ".")
	if one != "" {
		w := newReportWriter(format, one)
		return errors.Join(printNamedResults(w, servers, clients, hosts, one, format, compact, securityPolicy), w.Close())
	}
	if record, only := onlyResult(servers, clients, hosts, failed, format); only {
		fmt.Fprintln(stderr, "It holds one result, so this is its full report.")
		judgeRecords(servers, clients, hosts, securityPolicy)
		w := newReportWriter(format, recordName(record))
		return errors.Join(writeRecord(w, record, format, compact), w.Close())
	}
	w := newReportWriter(format, "readiness")
	return errors.Join(writeFromResults(w, servers, clients, hosts, failed, path, format, compact, securityPolicy), w.Close())
}

// onlyResult gives the one result of a file that holds nothing else, when its
// full report is what a reader would want: a readiness table of one has
// nothing to compare. A failed scan beside it keeps the table, which says
// so. Scripts read json, csv and cbom, so those keep one shape whatever the
// file holds.
func onlyResult(servers, clients, hosts []results.Record, failed []string, format string) (results.Record, bool) {
	all := slices.Concat(servers, clients, hosts)
	read := format == formatText || format == formatHTML || format == formatMarkdown
	if !read || len(all) != 1 || len(failed) > 0 {
		return results.Record{}, false
	}
	return all[0], true
}

// recordName names a record's report, for the file it may be saved to, as a
// scan names it.
func recordName(record results.Record) string {
	switch record.Kind {
	case results.KindServer:
		return record.Server.Target.Host + " " + record.Server.Target.Port.String()
	case results.KindClient:
		return "client " + record.Client.Client.IPAddress
	}
	return record.Host.Machine.HostName
}

// writeRecord writes one record's report in the chosen format, as the scan
// that made it would.
func writeRecord(w io.Writer, record results.Record, format string, compact bool) error {
	switch record.Kind {
	case results.KindServer:
		return writeServer(w, record.Server, format, compact)
	case results.KindClient:
		return writeClient(w, record.Client, format, compact)
	}
	return writeHost(w, record.Host, format, compact)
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
			return writeJSON(w, cbom.BuildEnvironment(subjects, servers, clients, hosts, nil, name), compact)
		case formatHTML, formatMarkdown:
			if len(hosts) > 0 {
				return fmt.Errorf("%q names %d results, including a machine, which cannot share a page: use -report text, or narrow the choice with -site or a fuller name", name, len(matches))
			}
			var parts []output.Part
			for _, record := range matches {
				parts = append(parts, output.Part{Server: record.Server, Client: record.Client})
			}
			if format == formatHTML {
				return output.WriteCombinedHTML(subjects, w, parts)
			}
			return output.WriteCombinedMarkdown(subjects, w, parts)
		}
	}
	for i, record := range matches {
		if i > 0 && format != formatJSON {
			fmt.Fprintln(w) // a blank line between text reports
		}
		if err := writeRecord(w, record, format, compact); err != nil {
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
		return writeJSON(w, cbom.Build(subjects, report), compact)
	case formatMarkdown:
		return output.WriteMarkdown(subjects, w, report)
	case formatHTML:
		return output.WriteHTML(subjects, w, report)
	}
	return output.WriteText(subjects, w, report)
}

func writeClient(w io.Writer, report *netreport.Client, format string, compact bool) error {
	switch format {
	case formatJSON:
		return writeJSON(w, report, compact)
	case formatCBOM:
		return writeJSON(w, cbom.BuildClient(subjects, report), compact)
	case formatMarkdown:
		return output.WriteClientMarkdown(subjects, w, report)
	case formatHTML:
		return output.WriteClientHTML(subjects, w, report)
	}
	return output.WriteClientText(subjects, w, report)
}

func writeHost(w io.Writer, report *hostreport.Report, format string, compact bool) error {
	switch format {
	case formatJSON:
		return writeJSON(w, report, compact)
	case formatCBOM:
		return writeJSON(w, cbom.BuildHost(subjects, report), compact)
	case formatMarkdown:
		return output.WriteHostMarkdown(subjects, w, report)
	case formatHTML:
		return output.WriteHostHTML(subjects, w, report)
	}
	return output.WriteHostText(subjects, w, report)
}

// judgeRecords judges every record read from a results file with the
// policy. A record holds facts only, so this is where its verdicts (and a
// machine's post-quantum readiness, by this version's rules) are worked
// out, the same judging a scan does when it is done. -from and
// -check-policy both read records through it, so they cannot disagree.
func judgeRecords(servers, clients, hosts []results.Record, pol *policy.Policy) {
	for _, record := range servers {
		pol.JudgeSavedServer(record.Server)
	}
	for _, record := range clients {
		record.Client.Verdicts = pol.JudgeClient(record.Client)
	}
	for _, record := range hosts {
		readiness.AssessSaved(subjects, record.Host)
		record.Host.Verdicts = pol.JudgeHost(record.Host)
	}
}

// writeFromResults writes what printFromResults prints, from the newest
// records (as results.Latest picks them) to w. source names where they came
// from, for the report.
func writeFromResults(w io.Writer, servers, clients, hosts []results.Record, failed []string, source, format string, compact bool, securityPolicy *policy.Policy) error {
	judgeRecords(servers, clients, hosts, securityPolicy)
	if format == formatCBOM {
		return writeJSON(w, cbom.BuildEnvironment(subjects, servers, clients, hosts, failed, source), compact)
	}
	report := estate.Build(subjects, servers, clients, hosts, failed, source)
	switch format {
	case formatHTML:
		return output.WriteReadinessHTML(w, report)
	case formatCSV:
		return output.WriteReadinessCSV(w, report)
	case formatMarkdown:
		return output.WriteReadinessMarkdown(subjects, w, report)
	case formatJSON:
		return writeJSON(w, report, compact)
	}
	return output.WriteReadinessText(subjects, w, report)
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
	lastClient := ""
	printReport := func(report *netreport.Client) error {
		printed++
		lastClient = report.Client.IPAddress
		if err := dest.save(results.NewClientRecord(report, origin, site)); err != nil {
			return err
		}
		if !wantReport {
			name := report.Client.IPAddress + " port " + report.Client.Port.String()
			brief := output.BriefClient(subjects, report)
			// As for servers: the summary in full when one client was
			// asked for, and a line each in a list of several.
			if options.Count == 1 {
				writeBrief(dest.messages(), name, asClient(brief))
			} else {
				fmt.Fprintln(dest.messages(), briefLine(name, brief))
			}
			return nil
		}
		if combine {
			parts = append(parts, output.Part{Client: report})
			fmt.Fprintf(stderr, "Client %d: %s port %s.\n", printed, report.Client.IPAddress, report.Client.Port.String())
			return nil
		}
		if printed > 1 && format != formatJSON && format != formatCBOM {
			fmt.Println() // a blank line between text reports
		}
		w := newReportWriter(format, "client "+report.Client.IPAddress)
		return errors.Join(writeClient(w, report, format, compact), w.Close())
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
		fmt.Fprintf(stderr, "Listening for %s clients on UDP %s %s...\n", listener.ClientsName(options.Protocol, port), udp.LocalAddr(), waitingFor)
	} else {
		tcp, err := net.Listen("tcp", address)
		if err != nil {
			return err
		}
		socket = tcp
		serve = func() error { return listener.Serve(tcp, options, printReport) }
		fmt.Fprintf(stderr, "Listening on %s %s...\n", tcp.Addr(), waitingFor)
	}
	defer socket.Close()

	// Say where the results are once listening ends.
	notes := dest.messages()
	if wantReport {
		notes = stderr
	}
	// Where the results are, and how to read them in full.
	after := func() {
		one := ""
		if printed == 1 {
			one = lastClient
		}
		dest.afterScan(notes, printed, one, site)
	}
	if !combine {
		err := serve()
		after()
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
		fmt.Fprintln(stderr, "Stopped.")
	}
	defer after()
	if len(parts) == 0 {
		fmt.Fprintln(stderr, "No client connected, so there is nothing to report.")
		return err
	}
	if printErr := printCombined(parts, format, "clients"); printErr != nil && err == nil {
		err = printErr
	}
	return err
}

// printPolicyWarnings prints anything in the policy file that is probably
// a mistake (such as a misspelt primitive), on standard error so it stays
// out of the report. The scan goes ahead.
func printPolicyWarnings(p *policy.Policy) {
	for _, warning := range p.Warnings {
		fmt.Fprintln(stderr, "warning:", warning)
	}
}

// writeJSON writes a report (or CBOM) as JSON, indented unless compact is true.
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
	fmt.Fprintln(stderr, "Usage: clavesight [net] [flags] host port")
	fmt.Fprintln(stderr, "       clavesight [net] [flags] host:port")
	fmt.Fprintln(stderr, "       clavesight [net] [flags] -targets file        (many servers)")
	fmt.Fprintln(stderr, "       clavesight [net] [flags] -listen [address]:port   (report on clients instead)")
	fmt.Fprintln(stderr, "       clavesight [net] -from results.jsonl          (post-quantum readiness of everything saved; -report cbom for one CBOM)")
	fmt.Fprintln(stderr, "       clavesight host [flags]                       (scan this machine; clavesight host -h for its flags)")
	fmt.Fprintln(stderr, "       clavesight nmap-to-list file.xml > targets.txt   (nmap's output into a list for -targets; scans nothing)")
	fmt.Fprintln(stderr, "       clavesight -version                           (which version this is)")
	fmt.Fprintln(stderr)
	fmt.Fprintln(stderr, "Flags may also go after the host and port.")
	fmt.Fprintln(stderr)
	fmt.Fprintln(stderr, "Flags for the network scan (\"net\" may be left out):")
	flag.PrintDefaults()
}
