package main

// "clavesight report": what a results file holds, without scanning again.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"

	"github.com/spf13/cobra"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/render/cbom"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// reportOptions are the options of "clavesight report".
type reportOptions struct {
	printOptions
	name, site string
}

// reportCommand makes "clavesight report".
func reportCommand() *cobra.Command {
	o := &reportOptions{}
	command := &cobra.Command{
		Use:   "report [FILE]",
		Short: "Report on saved results",
		Long: "Report on the newest result for each server, client and machine in a results\n" +
			"file (clavesight.jsonl if none is given): the post-quantum readiness overview,\n" +
			"or the full report if the file holds one result or --name picks one.\n" +
			"--full gives the overview and then every report in full.",
		Example: "  clavesight report\n" +
			"  clavesight report --name web01\n" +
			"  clavesight report --full --format html > everything.html\n" +
			"  clavesight report monday.jsonl --format cbom > monday.cbom.json",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 1 {
				return errors.New("report reads one results file (join several into one first)")
			}
			return nil
		},
	}
	command.RunE = func(command *cobra.Command, args []string) error { return o.run(command, args) }

	flags := newFlags(command)
	o.printOptions.addTo(flags, "give every result in full, after the overview",
		"`FORMAT`: text, json, markdown, html, cbom (one CBOM of everything) or csv (overview only)")
	flags.StringVar(&o.name, "name", "", "give the full report of this server, client or machine `NAME` (a host name, host:port, address or machine name)")
	flags.StringVar(&o.site, "site", "", "report on the network of this `NAME` only")
	return command
}

// run checks the options and reports.
func (o *reportOptions) run(command *cobra.Command, args []string) error {
	if err := o.printOptions.check("report", readinessFormats); err != nil {
		return err
	}
	if command.Flags().Changed("name") {
		if o.name == "" {
			return errors.New("--name needs the name of a server, client or machine")
		}
		if o.format == formatCSV {
			return errors.New("--name gives one full report, which cannot be CSV; use another --format")
		}
	}
	securityPolicy, err := o.loadPolicy()
	if err != nil {
		return err
	}
	path := defaultSaveFile
	if len(args) == 1 {
		path = args[0]
	} else if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return failure{fmt.Errorf("there is no %s in this folder: scan something first, or name a results file", path)}
	}
	if err := printFromResults(path, o.site, o.name, o.full, o.format, o.compact, securityPolicy); err != nil {
		return failure{err}
	}
	return nil
}

// printFromResults reports on the newest results in a results file: the
// post-quantum readiness report (format text, html, csv, markdown or json), or one
// environment-wide CBOM (format cbom). site, if given, keeps only the
// results of that site. one, if given, is the name of a single server,
// client or machine to give in full instead (see printNamedResults). full
// adds every full report after the readiness report. A file
// with a single result is given in full without being asked (see
// onlyResult).
func printFromResults(path, site, one string, full bool, format string, compact bool, securityPolicy *policy.Policy) error {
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
	return errors.Join(writeFromResults(w, servers, clients, hosts, failed, path, full, format, compact, securityPolicy), w.Close())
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
				return fmt.Errorf("%q names %d results, including a machine, which cannot share a page: use --format text, or narrow the choice with --site or a fuller name", name, len(matches))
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

// writeFromResults writes what printFromResults prints, from the newest
// records (as results.Latest picks them) to w. source names where they came
// from, for the report. full adds every full report; a CBOM holds them all
// without it.
func writeFromResults(w io.Writer, servers, clients, hosts []results.Record, failed []string, source string, full bool, format string, compact bool, securityPolicy *policy.Policy) error {
	judgeRecords(servers, clients, hosts, securityPolicy)
	if format == formatCBOM {
		return writeJSON(w, cbom.BuildEnvironment(subjects, servers, clients, hosts, failed, source), compact)
	}
	report := estate.Build(subjects, servers, clients, hosts, failed, source)
	if full {
		return writeFullFromResults(w, report, format, compact)
	}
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

// fullReadiness is the JSON of "report --full": the readiness report with
// every full report added, each as a scan of it would give it, in the order
// of the readiness report's lines.
type fullReadiness struct {
	*estate.Report
	Reports fullReports `json:"reports"`
}

type fullReports struct {
	Servers  []*netreport.Server  `json:"servers"`
	Machines []*hostreport.Report `json:"machines"`
	Clients  []*netreport.Client  `json:"clients"`
}

// writeFullFromResults writes the readiness report and then every report in
// it (formats text, markdown, html and json).
func writeFullFromResults(w io.Writer, report *estate.Report, format string, compact bool) error {
	switch format {
	case formatHTML:
		return output.WriteReadinessFullHTML(subjects, w, report)
	case formatMarkdown:
		return output.WriteReadinessFullMarkdown(subjects, w, report)
	case formatJSON:
		reports := fullReports{Servers: []*netreport.Server{}, Machines: []*hostreport.Report{}, Clients: []*netreport.Client{}}
		for _, item := range report.Reports() {
			switch record := item.Record; record.Kind {
			case results.KindServer:
				reports.Servers = append(reports.Servers, record.Server)
			case results.KindHost:
				reports.Machines = append(reports.Machines, record.Host)
			case results.KindClient:
				reports.Clients = append(reports.Clients, record.Client)
			}
		}
		return writeJSON(w, fullReadiness{report, reports}, compact)
	}
	return output.WriteReadinessFullText(subjects, w, report)
}
