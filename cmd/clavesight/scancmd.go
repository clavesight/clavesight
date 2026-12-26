package main

// "clavesight scan", which scans one server or a list of them, and is also
// what "clavesight HOST PORT" does.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/scan/machineid"
	"github.com/clavesight/clavesight/internal/scan/protocols/openvpn"
	"github.com/clavesight/clavesight/internal/scan/scanner"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// scanOptions are the options of a scan.
type scanOptions struct {
	printOptions
	saveOptions

	timeout         time.Duration
	serverName      string // --sni
	protocol        string
	openVPNKeyFile  string
	followRedirects bool
	redirectCheck   string
	quicCheck       string

	targetsFile string
	parallel    int
}

// scanCommand makes the scan command, under the name use gives: "scan", or
// the program's own for the short form (commands.go).
func scanCommand(use string) *cobra.Command {
	o := &scanOptions{}
	command := &cobra.Command{
		Use:     use,
		Aliases: []string{"net"},
		Short:   "Scan a server, or a list of servers",
		Long: "Scan a server's cryptography: give its host and port (or host:port), or a\n" +
			"list of servers with --targets.",
		Example: "  clavesight scan example.com 443\n" +
			"  clavesight scan example.com 443 --full\n" +
			"  clavesight scan --targets servers.txt --format html > servers.html",
	}
	command.RunE = func(command *cobra.Command, args []string) error { return o.run(command, args) }

	flags := newFlags(command)
	o.printOptions.addTo(flags, fullHelp, formatHelp)
	o.saveOptions.addTo(flags, "the `NAME` of the network scanned, saved with each result",
		"save this `NAME` for the machine doing the scan, not its own")
	flags.StringVar(&o.targetsFile, "targets", "", "scan every server listed in this `FILE`, one \"host port\" to a line; - reads standard input")
	flags.IntVar(&o.parallel, "parallel", 4, "with --targets, how many to scan at once")
	flags.StringVar(&o.protocol, "protocol", scanner.ProtocolAuto, "what the server speaks: "+strings.Join(scanner.AllProtocols(), ", "))
	flags.DurationVar(&o.timeout, "timeout", 5*time.Second, "how long to wait for each connection and reply")
	flags.StringVar(&o.serverName, "sni", "", "TLS: the host `NAME` to send (and the XMPP domain); default: the host given, unless an IP address")
	flags.BoolVar(&o.followRedirects, "follow-redirects", false, "TLS: also scan a server in the same domain that HTTPS redirects to (up to 3)")
	flags.StringVar(&o.redirectCheck, "redirect-check", "auto", "TLS: make the web request that finds redirects: auto (usual web ports), on or off")
	flags.StringVar(&o.quicCheck, "quic-check", "on", "TLS: scan HTTP/3 (QUIC) too where the server advertises it: on or off")
	flags.StringVar(&o.openVPNKeyFile, "openvpn-key", "", "OpenVPN: the server's tls-auth or tls-crypt key `FILE`, or a client's tls-crypt-v2 key")
	return command
}

// run checks the options and scans.
func (o *scanOptions) run(command *cobra.Command, args []string) error {
	// Zero would quietly mean the default, and less than zero would make
	// every connection time out at once.
	if o.timeout <= 0 {
		return fmt.Errorf("--timeout needs a length of time above zero, such as 10s or 1m30s, not %v", o.timeout)
	}
	if !slices.Contains(scanner.AllProtocols(), o.protocol) {
		return fmt.Errorf("--protocol must be one of: %s", strings.Join(scanner.AllProtocols(), ", "))
	}
	switch o.redirectCheck {
	case scanner.RedirectAuto, scanner.RedirectOn, scanner.RedirectOff:
	default:
		return fmt.Errorf("--redirect-check must be auto, on or off, not %q", o.redirectCheck)
	}
	switch o.quicCheck {
	case scanner.QUICCheckOn, scanner.QUICCheckOff:
	default:
		return fmt.Errorf("--quic-check must be on or off, not %q", o.quicCheck)
	}
	if command.Flags().Changed("parallel") && o.targetsFile == "" {
		return errors.New("--parallel is used with --targets only")
	}
	if err := o.printOptions.check("a scan", scanFormats); err != nil {
		return err
	}
	securityPolicy, err := o.loadPolicy()
	if err != nil {
		return err
	}
	options, err := sharedScanOptions(o)
	if err != nil {
		return err
	}
	targets, parallel, err := chooseTargets(o, args)
	if err != nil {
		return err
	}
	// Last of the checks: finding that the results file can be written
	// makes it, which a refused command line should not.
	dest, err := o.destination(o.wanted(), command.Flags().Changed("save"))
	if err != nil {
		return err
	}
	return runScans(o, targets, parallel, options, securityPolicy, dest, machineid.ThisMachine(o.machine))
}

// sharedScanOptions are the settings every server is scanned with (a line of
// --targets may change some of them).
func sharedScanOptions(o *scanOptions) (scanner.Options, error) {
	var openVPNKey *openvpn.Key
	if o.openVPNKeyFile != "" {
		key, err := openvpn.LoadKey(o.openVPNKeyFile)
		if err != nil {
			return scanner.Options{}, fmt.Errorf("--openvpn-key: %w", err)
		}
		openVPNKey = key
	}
	options := scanner.Options{
		Protocol:   o.protocol,
		ServerName: o.serverName,
		Timeout:    o.timeout,

		FollowRedirects: o.followRedirects,
		RedirectCheck:   o.redirectCheck,
		QUICCheck:       o.quicCheck,
	}
	if openVPNKey != nil { // a nil pointer would look like a key
		options.OpenVPNKey = openVPNKey
	}
	return options, nil
}

// chooseTargets gives the servers to scan, a list from a file or the one on
// the command line, and how many to scan at once.
func chooseTargets(o *scanOptions, args []string) ([]target, int, error) {
	if o.targetsFile == "" {
		host, port, err := hostAndPort(args)
		if err != nil {
			return nil, 0, err
		}
		return []target{{Host: host, Port: port}}, 1, nil
	}
	if len(args) > 0 {
		return nil, 0, errors.New("give either --targets or a host and port, not both")
	}
	if o.parallel < 1 {
		return nil, 0, errors.New("--parallel must be at least 1")
	}
	targets, err := readTargets(o.targetsFile)
	if err != nil {
		return nil, 0, err
	}
	return targets, o.parallel, nil
}

// runScans scans one server, or every server in a list. Each result is
// saved as soon as it is ready. The reader gets a summary (the summary lines
// for one server, a line each for a list), or, if asked for (see
// printOptions.wanted), the full reports.
func runScans(o *scanOptions, targets []target, parallel int, options scanner.Options, securityPolicy *policy.Policy, dest destination, origin results.Origin) error {
	format := o.format
	messages := dest.messages()

	if o.targetsFile != "" {
		fmt.Fprintf(stderr, "Scanning %s, %d at a time...\n", wording.Count(len(targets), "target"), parallel)
	}

	// As HTML or Markdown, several targets make one page (or
	// document): the reports are kept in parts, in the list's order, and
	// written when every scan has finished.
	combine := o.wanted() && len(targets) > 1 && (format == formatHTML || format == formatMarkdown)
	parts := make([]output.Part, len(targets))

	failures := 0

	// Every record says how many targets there were (results.Record.RunTargets).
	count := len(targets)

	// A list as JSON is JSON Lines, a line for every target, those that
	// failed too, whatever the length of the list.
	asLines := format == formatJSON && o.targetsFile != ""
	print := func(record results.Record, name string) {
		w := newReportWriter(format, name)
		if err := errors.Join(writeRecord(w, record, format, o.compact || asLines), w.Close()); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			failures++
		}
	}

	// Run the scans. Each report is saved (and printed, if asked for) as
	// soon as it is ready; a target that fails does not stop the others.
	printed, finished := 0, 0
	lastName := ""
	scanTargets(targets, options, securityPolicy, parallel, func(place int, t target, report *netreport.Server, scanErr error) {
		finished++
		targetSite := o.site
		if t.Site != "" {
			targetSite = t.Site
		}
		if scanErr != nil {
			failures++
			fmt.Fprintf(stderr, "error: %s: %v\n", targetName(t), scanErr)
			parts[place] = output.Part{Name: targetName(t), Failure: scanErr.Error()}
			record := results.NewErrorRecord(t.Host, t.Port, scanErr, origin, targetSite)
			record.RunTargets = &count
			if err := dest.save(record); err != nil {
				failures++
			}
			if o.wanted() && format == formatJSON {
				print(record, targetName(t))
			}
			return
		}
		printed++
		lastName = results.HostAndPort(report.Target)
		record := results.NewServerRecord(report, origin, targetSite)
		record.RunTargets = &count
		if err := dest.save(record); err != nil {
			failures++
		}
		if !o.wanted() {
			// A web server's HTTP/3 service has answers of its own.
			for _, service := range []*netreport.Server{report, report.QUICScan} {
				if service == nil {
					continue
				}
				name, brief := service.Target.Host+" port "+service.Target.Port.String(), output.BriefServer(subjects, service)
				if len(targets) == 1 {
					writeBrief(messages, name, brief)
				} else {
					fmt.Fprintln(messages, briefLine(name, brief))
				}
			}
			return
		}
		if combine {
			parts[place] = output.Part{Server: report}
			fmt.Fprintf(stderr, "Scanned %s (%d of %d).\n", targetName(t), finished, len(targets))
			return
		}
		if printed > 1 && format != formatJSON && format != formatCBOM {
			fmt.Println() // a blank line between text reports
		}
		print(record, report.Target.Host+" "+report.Target.Port.String())
	})

	if combine {
		if err := printCombined(parts, format, "servers"); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			failures++
		}
	}

	if len(targets) > 1 {
		fmt.Fprintf(stderr, "Finished: %d scanned, %d failed.\n", printed, len(targets)-printed)
	}
	// Where the results are, and how to read them in full.
	one := ""
	if len(targets) == 1 {
		one = lastName
	}
	if o.wanted() {
		messages = stderr // stdout holds the report
	}
	dest.afterScan(messages, len(targets), one, o.site, o.wanted())
	if failures > 0 {
		return errReported
	}
	return nil
}
