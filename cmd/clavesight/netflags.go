package main

// The network scan's command line: what each flag is, and the checks on the
// flags that more than one mode shares.

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/clavesight/clavesight/listener"
	"github.com/clavesight/clavesight/scanner"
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

	// How to print.
	asJSON, asCBOM, asHTML, asCSV, asMarkdown bool
	compact                                   bool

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
	outputFile  string
	fromFile    string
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
	flag.BoolVar(&o.asJSON, "json", false, "print the report as JSON instead of text")
	flag.BoolVar(&o.asCBOM, "cbom", false, "print the report as a CycloneDX 1.7 CBOM (Cryptography Bill of Materials) instead of text")
	flag.BoolVar(&o.asHTML, "html", false, "print the report as one web page: with -from the post-quantum readiness report, otherwise the scan report (one report only)")
	flag.BoolVar(&o.asCSV, "csv", false, "with -from: print the post-quantum readiness report as CSV, for a spreadsheet")
	flag.BoolVar(&o.asMarkdown, "markdown", false, "print the report as Markdown, for a ticket or a wiki: with -from the post-quantum readiness report, otherwise the scan report")
	flag.BoolVar(&o.compact, "compact", false, "with -json or -cbom: print the JSON on one line instead of indented")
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
	flag.StringVar(&o.outputFile, "output", "", "also add each report to the end of this results file (JSON Lines), keeping a history of every scan; report on it with -from")
	flag.StringVar(&o.fromFile, "from", "", "instead of scanning, read a results file written with -output and report on the newest result for each server, client and host: the post-quantum readiness report (text, or -html, -csv, -json), or with -cbom one environment-wide CBOM")
	flag.StringVar(&o.checkPolicy, "check-policy", "", "with -policy: classify the results in this file (written with -output) again with the policy file and list the rules in it that decided nothing, such as misspelt names")
	flag.StringVar(&o.site, "site", "", "with -output: the name of the network being scanned, or for -listen the network its clients are in (for example london), saved with each result so the same private address at two sites counts as two servers or clients; with -from: report on this site only")
	flag.StringVar(&o.machine, "machine", "", "with -output: the name to save as the machine doing the scan, instead of its host name and detected machine ID (for cloned virtual machines, which can share an ID)")
	flag.Usage = printUsage
	flag.CommandLine.Parse(args)
	o.args = flag.Args()
	return o
}

// formats counts how many of the given output format flags were typed.
func formats(chosen ...bool) int {
	count := 0
	for _, on := range chosen {
		if on {
			count++
		}
	}
	return count
}

// scanFormat is how scan reports are printed: text, json, cbom, markdown or
// html.
func (o *netOptions) scanFormat() string {
	switch {
	case o.asJSON:
		return "json"
	case o.asCBOM:
		return "cbom"
	case o.asMarkdown:
		return "markdown"
	case o.asHTML:
		return "html"
	}
	return "text"
}

// readinessFormat is scanFormat for -from, whose report can also be CSV.
func (o *netOptions) readinessFormat() string {
	switch {
	case o.asCBOM:
		return "cbom"
	case o.asHTML:
		return "html"
	case o.asCSV:
		return "csv"
	case o.asMarkdown:
		return "markdown"
	case o.asJSON:
		return "json"
	}
	return "text"
}

// checkChoices stops the program, with exit code 2, on flags that are wrong
// whichever mode runs: a bad value, two formats, or a flag that would do
// nothing.
func (o *netOptions) checkChoices() {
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

	// -from has its own rule about formats (see runFromResults).
	if o.fromFile == "" && formats(o.asJSON, o.asCBOM, o.asMarkdown, o.asHTML) > 1 {
		usageError("choose one of -json, -cbom, -markdown and -html, not several")
	}
	if err := checkFlagUse(flagUse{
		given:  flagsGiven(flag.CommandLine),
		json:   o.asJSON,
		cbom:   o.asCBOM,
		listen: o.listenAddress != "",
		target: o.targetsFile != "",
	}); err != nil {
		usageError(err)
	}
	if o.asCSV && o.fromFile == "" {
		usageError("-csv is used with -from")
	}
}

// usageError reports a mistake on the command line and stops the program
// with exit code 2.
func usageError(message any) {
	fmt.Fprintln(os.Stderr, "error:", message)
	os.Exit(2)
}
