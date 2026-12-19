package main

// The network scan's command line: what each flag is, and the checks on the
// flags that more than one mode shares.

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/scan/listener"
	"github.com/clavesight/clavesight/internal/scan/scanner"
)

// netOptions is the network scan's command line, read into one place.
type netOptions struct {
	args []string // what follows the flags: the host and port to scan

	// How to scan.
	timeout         time.Duration
	serverName      string // -sni
	protocol        string
	openVPNKeyFile  string
	followRedirects bool
	redirectCheck   string
	quicCheck       string

	// How to print: format is chosen from reportTyped by checkChoices, once
	// the mode is known (formatflag.go). Without -report a scan prints a
	// short summary (wantReport is false); -from always prints a report.
	reportTyped string // -report as typed, "" if not given
	wantReport  bool   // a full report is to be printed
	format      string
	compact     bool

	// The security policy.
	policyFile  string
	writePolicy bool
	checkPolicy string // a results file

	// Listening mode.
	listenAddress string
	count         int

	// A list of targets, and the results file.
	targetsFile string
	parallel    int
	saveTyped   string // -save as typed (see chooseDestination)
	saveGiven   bool   // -save was typed
	save        destination
	fromFile    string
	reportOne   string // -target: with -from, the one result to give in full
	site        string
	machine     string
}

// parseNetFlags reads the command line. On a mistake it prints the usage and
// stops the program.
func parseNetFlags(args []string) *netOptions {
	o := &netOptions{}
	flag.DurationVar(&o.timeout, "timeout", 5*time.Second, "how long to wait for each connection and reply")
	flag.StringVar(&o.serverName, "sni", "", "TLS only: host name to send to the server, and the domain for XMPP (default: the host given, unless it is an IP address)")
	flag.StringVar(&o.protocol, "protocol", scanner.ProtocolAuto, "protocol to scan: "+strings.Join(scanner.AllProtocols(), ", ")+
		"; with -listen: "+strings.Join(listener.AllProtocols(), ", "))
	flag.StringVar(&o.reportTyped, "report", "", "print the full report instead of a summary: text, json, markdown (for a ticket or a wiki), html (one web page) or cbom (a CycloneDX 1.7 Cryptography Bill of Materials); "+
		"with -from also csv (for a spreadsheet), and -from alone prints the readiness report as text (or, if the file holds one result, that result in full). With -targets or -listen, html and markdown put every report on one page, and json and cbom give one document each")
	flag.BoolVar(&o.compact, "compact", false, "with -report json or cbom: print the JSON on one line instead of indented")
	flag.StringVar(&o.policyFile, "policy", "", "security policy file (JSON) used to classify the results (default: the built-in policy)")
	flag.BoolVar(&o.writePolicy, "write-policy", false, "print the built-in security policy, as a starting point for your own, and exit")
	flag.StringVar(&o.listenAddress, "listen", "", "listening mode: wait for clients (TLS, SSH, STARTTLS or IKE) on this address (for example :8443) and report what each offers, instead of scanning a server")
	flag.StringVar(&o.openVPNKeyFile, "openvpn-key", "", "OpenVPN only: the server's tls-auth or tls-crypt key file, without which such a server does not answer")
	flag.BoolVar(&o.followRedirects, "follow-redirects", false, "TLS only: if the server redirects HTTPS visitors to another server in the same domain, scan that server too (up to 3 redirects)")
	flag.StringVar(&o.redirectCheck, "redirect-check", "auto", "TLS only: make the web request that finds HTTPS redirects: auto (on usual web ports such as 443 and 8443 only), on (every port) or off (never)")
	flag.StringVar(&o.quicCheck, "quic-check", "on", "TLS only: if the web request finds that the server advertises HTTP/3, scan its QUIC service too: on or off (another server named in the advert is scanned only with -follow-redirects, within the same domain)")
	flag.IntVar(&o.count, "count", 1, "with -listen: how many clients to report on before stopping (0: until stopped with Ctrl-C)")
	flag.StringVar(&o.targetsFile, "targets", "", "scan every target listed in this file, one per line (\"host port\" or \"host:port\", optionally followed by settings such as protocol=..., sni=..., site=..., openvpn-key=..., timeout=..., redirect-check=... and quic-check=...); \"-\" reads standard input. To scan what nmap found, first turn its XML output into a list with: clavesight nmap-to-list scan.xml")
	flag.IntVar(&o.parallel, "parallel", 4, "with -targets: how many servers to scan at the same time")
	flag.StringVar(&o.saveTyped, "save", defaultSaveFile, "the results file (JSON Lines) that every scan is added to, keeping a history; read it with -from. \"none\" saves nothing; \"-\" writes the results to standard output instead")
	flag.StringVar(&o.reportOne, "target", "", "with -from: give the full report of every server, client or machine of this name (a host name, host:port, a client's IP address or a machine's name), in the chosen -report format (text if none), instead of the readiness report; not csv. Not needed when the file holds only one result. Not to be confused with -targets, a list of servers to scan")
	flag.StringVar(&o.fromFile, "from", "", "instead of scanning, read a results file written with -save and report on the newest result for each server, client and host: the post-quantum readiness report (in full if there is only one result), or with -report cbom one environment-wide CBOM")
	flag.StringVar(&o.checkPolicy, "check-policy", "", "with -policy: classify the results in this file (written with -save) again with the policy file and list the rules in it that decided nothing, such as misspelt names")
	flag.StringVar(&o.site, "site", "", "with a scan: the name of the network being scanned, or for -listen the network its clients are in (for example london), saved with each result so the same private address at two sites counts as two servers or clients; with -from: report on this site only")
	flag.StringVar(&o.machine, "machine", "", "the name to save as the machine doing the scan, instead of its host name and detected machine ID (for cloned virtual machines, which can share an ID)")
	flag.Usage = printUsage
	if err := checkRetiredFlags(args); err != nil {
		usageError(err)
	}
	// flag.CommandLine stops the program itself on a mistake.
	o.args, _ = parseAnywhere(flag.CommandLine, args)
	o.saveGiven = flagsGiven(flag.CommandLine)["save"]
	o.save = chooseDestination(o.saveTyped, o.saveGiven)
	return o
}

// parseAnywhere parses args, letting flags come before, between or after the
// other words ("example.com 443 -report html"), as most programs do, and
// returns those words. The flag package alone stops at the first of them. A
// "--" still ends the flags: everything after it is a word.
func parseAnywhere(flags *flag.FlagSet, args []string) (words []string, err error) {
	for {
		if err := flags.Parse(args); err != nil {
			return nil, err
		}
		rest := flags.Args()
		if used := len(args) - len(rest); used > 0 && args[used-1] == "--" {
			return append(words, rest...), nil
		}
		if len(rest) == 0 {
			return words, nil
		}
		words, args = append(words, rest[0]), rest[1:]
	}
}

// checkChoices stops the program, with exit code 2, on flags that are wrong
// whichever mode runs: a bad value, two formats, a format the mode does not
// offer, or a flag that would do nothing. It also sets o.format.
func (o *netOptions) checkChoices() {
	// Zero would quietly mean the default, and less than zero would make
	// every connection time out at once.
	if o.timeout <= 0 {
		usageError(fmt.Sprintf("-timeout needs a length of time above zero, such as 10s or 1m30s, not %v", o.timeout))
	}
	switch o.redirectCheck {
	case scanner.RedirectAuto, scanner.RedirectOn, scanner.RedirectOff:
	default:
		usageError(fmt.Sprintf("-redirect-check must be auto, on or off, not %q", o.redirectCheck))
	}
	switch o.quicCheck {
	case scanner.QUICCheckOn, scanner.QUICCheckOff:
	default:
		usageError(fmt.Sprintf("-quic-check must be on or off, not %q", o.quicCheck))
	}

	// The readiness report (-from) can also be CSV; a scan cannot.
	what, allowed := "a scan or -listen", scanFormats
	if o.fromFile != "" {
		what, allowed = "the readiness report (-from)", readinessFormats
	}
	format, err := chooseFormat(o.reportTyped, what, allowed)
	if err != nil {
		usageError(err)
	}
	o.format = format
	o.wantReport = o.reportTyped != "" || o.fromFile != ""
	if err := checkReportAndSave(o.reportTyped != "", o.save); err != nil {
		usageError(err)
	}

	if err := checkFlagUse(flagUse{
		given:  flagsGiven(flag.CommandLine),
		format: o.format,
		report: o.reportTyped != "",
		listen: o.listenAddress != "",
		target: o.targetsFile != "",
		from:   o.fromFile != "",
	}); err != nil {
		usageError(err)
	}
}

// usageError reports a mistake on the command line and stops the program
// with exit code 2.
func usageError(message any) {
	fmt.Fprintln(stderr, "error:", message)
	os.Exit(2)
}
