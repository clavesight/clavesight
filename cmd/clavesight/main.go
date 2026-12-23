// Command clavesight reports on the asymmetric (public key) cryptography of
// servers, clients and machines, above all to find systems that will not be
// ready for post-quantum cryptography. Output is text, JSON or a CycloneDX
// CBOM.
//
// Its commands are:
//
//	clavesight host                   scan the machine clavesight runs on (hostcmd.go)
//	clavesight scan HOST PORT         scan a server, or a list of them (scancmd.go);
//	                                  "clavesight HOST PORT" is the same
//	clavesight listen ADDRESS         report on the clients that connect (listencmd.go)
//	clavesight report [FILE]          report on a results file (reportcmd.go)
//	clavesight policy write | check   the security policy (policycmd.go)
//	clavesight nmap-to-list FILE      turn nmap's output into a list of targets
//	                                  (nmapcmd.go); scans nothing
//	clavesight version                the version
//
// (To scan a server that is really called "host" or "report", write
// "clavesight scan host 443".)
//
// commands.go builds the commands, options.go holds the options they share,
// and this file the writing of reports. The protocols are in protocols/, the
// scanning in scanner/, listening mode in listener/, the saved history in
// results/ and the readiness report in estate/. docs/README.md lists every
// option, with examples.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/render/cbom"
	"github.com/clavesight/clavesight/internal/render/jsonreport"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// subjects are the checks there are, handed to what judges and draws.
var subjects = list.All()

func main() {
	os.Exit(run(os.Args[1:]))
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

// printPolicyWarnings prints anything in the policy file that is probably
// a mistake (such as a misspelt primitive), on standard error so it stays
// out of the report. The scan goes ahead.
func printPolicyWarnings(p *policy.Policy) {
	for _, warning := range p.Warnings {
		fmt.Fprintln(stderr, "warning:", warning)
	}
}

// writeJSON writes a CBOM, indented unless compact is true.
func writeJSON(w io.Writer, report any, compact bool) error {
	encoder := json.NewEncoder(w)
	if !compact {
		encoder.SetIndent("", "  ")
	}
	return encoder.Encode(report)
}

// writeRecord writes the report of one judged record in the chosen format
// (text, json, markdown, html or cbom), as the scan that made it prints it.
func writeRecord(w io.Writer, record results.Record, format string, compact bool) error {
	switch {
	case format == formatJSON:
		return jsonreport.Write(w, jsonreport.New(subjects, record), compact)
	case record.Kind == results.KindServer:
		return writeServer(w, record.Server, format, compact)
	case record.Kind == results.KindClient:
		return writeClient(w, record.Client, format, compact)
	}
	return writeHost(w, record.Host, format, compact)
}

// writeServer, writeClient and writeHost write one report in a format that is
// about the report alone, not the record it is in (all but json).
func writeServer(w io.Writer, report *netreport.Server, format string, compact bool) error {
	switch format {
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
// policy, as a new scan's report is judged (package judge). "report" and
// "policy check" both read records through it, so they cannot disagree.
func judgeRecords(servers, clients, hosts []results.Record, pol *policy.Policy) {
	for _, record := range servers {
		judge.Server(pol, record.Server)
	}
	for _, record := range clients {
		judge.Client(pol, record.Client)
	}
	for _, record := range hosts {
		judge.Host(subjects, pol, record.Host)
	}
}

// hostAndPort works out the host and port from the command line, which may
// be given as "host port" or "host:port". The port must be a number from 1
// to 65535: anything else could never connect, and would otherwise be
// scanned, and saved, as a failed target with no port.
func hostAndPort(args []string) (string, string, error) {
	var host, port string
	switch len(args) {
	case 1:
		var err error
		host, port, err = net.SplitHostPort(args[0])
		if err != nil {
			return "", "", fmt.Errorf("could not read %q as host:port", args[0])
		}
	case 2:
		host, port = args[0], args[1]
	default:
		return "", "", fmt.Errorf("please give a host and a port")
	}
	// An IPv6 address keeps its brackets when its port is a word of its own.
	if inside, found := strings.CutPrefix(host, "["); found && strings.HasSuffix(inside, "]") {
		host = strings.TrimSuffix(inside, "]")
	}
	if host == "" {
		return "", "", fmt.Errorf("the host is empty")
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return "", "", fmt.Errorf("%q is not a port: use a number from 1 to 65535", port)
	}
	// Written the one way ("0443" is 443), so that a failed scan and a later
	// one that works are saved as the same server.
	return host, strconv.Itoa(number), nil
}
