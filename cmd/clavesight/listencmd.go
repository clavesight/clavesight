package main

// "clavesight listen": report on the clients that connect.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/scan/listener"
	"github.com/clavesight/clavesight/internal/scan/machineid"
	"github.com/clavesight/clavesight/internal/scan/protocols/openvpn"
	"github.com/clavesight/clavesight/internal/util/crash"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// listenOptions are the options of listening.
type listenOptions struct {
	printOptions
	saveOptions

	protocol string
	timeout  time.Duration
	count    int

	openVPNKeyFile string
}

// listenCommand makes "clavesight listen".
func listenCommand() *cobra.Command {
	o := &listenOptions{}
	command := &cobra.Command{
		Use:   "listen [ADDRESS]:PORT",
		Short: "Report what connecting clients offer",
		Long: "Wait for clients (TLS, SSH, STARTTLS, VNC, OpenVPN,\n" +
			"DTLS or IKE) on this address, and report the\n" +
			"cryptography each one offers.",
		Example: "  clavesight listen :8443\n" +
			"  clavesight listen :2525 --protocol smtp --count 0",
		Args: exactArguments(1, "give the one address to listen on, such as :8443"),
	}
	command.RunE = func(command *cobra.Command, args []string) error { return o.run(command, args[0]) }

	flags := newFlags(command)
	o.printOptions.addTo(flags, fullHelp, formatHelp)
	o.saveOptions.addTo(flags, "the `NAME` of the network the clients are in, saved with each result",
		"save this `NAME` for the listening machine, not its own")
	flags.IntVar(&o.count, "count", 1, "how many clients to report on before stopping; 0: until Ctrl-C")
	flags.StringVar(&o.protocol, "protocol", listener.ProtocolAuto, "what the clients speak: "+strings.Join(listener.AllProtocols(), ", "))
	flags.StringVar(&o.openVPNKeyFile, "openvpn-key", "", "OpenVPN: the clients' tls-auth or tls-crypt key `FILE`, or their server's tls-crypt-v2 key")
	flags.DurationVar(&o.timeout, "timeout", 5*time.Second, "how long to wait for each client's messages")
	return command
}

// run checks the options and listens.
func (o *listenOptions) run(command *cobra.Command, address string) error {
	// Check all this before taking the port, so a mistake is reported
	// straight away.
	if o.timeout <= 0 {
		return fmt.Errorf("--timeout needs a length of time above zero, such as 10s or 1m30s, not %v", o.timeout)
	}
	if _, _, err := net.SplitHostPort(address); err != nil {
		return fmt.Errorf("could not read %q as an address to listen on: give a port with a colon before it, such as :8443, or an address and port", address)
	}
	if !slices.Contains(listener.AllProtocols(), o.protocol) {
		return errors.New("--protocol must be one of: " + strings.Join(listener.AllProtocols(), ", "))
	}
	if o.count < 0 {
		return errors.New("--count cannot be negative")
	}
	options := listener.Options{Protocol: o.protocol, Count: o.count, Timeout: o.timeout}
	if o.openVPNKeyFile != "" {
		key, err := openvpn.LoadKey(o.openVPNKeyFile)
		if err != nil {
			return fmt.Errorf("--openvpn-key: %w", err)
		}
		options.Key = key
	}
	if err := o.printOptions.check("listening", scanFormats); err != nil {
		return err
	}
	securityPolicy, err := o.loadPolicy()
	if err != nil {
		return err
	}
	dest, err := o.destination(o.wanted(), command.Flags().Changed("save"))
	if err != nil {
		return err
	}
	origin := machineid.ThisMachine(o.machine)
	if err := listen(address, options, securityPolicy, o.format, o.compact, o.wanted(), dest, origin, o.site); err != nil {
		return failure{err}
	}
	return nil
}

// listen runs listening mode: it waits for clients on address and prints
// a summary (or, if asked for, the full report: wantReport) on each one as
// soon as it is ready, in the chosen format, and saves each to dest. With
// --format json several clients are JSON Lines, a line for each; with cbom each
// client gets its own document. With html or markdown and
// more than one client (--count other than 1), the reports are kept and
// printed together as one page or document when the last client is done,
// or when Ctrl-C is pressed. The protocol and count have already been
// checked by the command.
func listen(address string, options listener.Options, securityPolicy *policy.Policy, format string, compact, wantReport bool, dest destination, origin results.Origin, site string) error {
	// Say what is happening on stderr, so it stays out of the report.
	waitingFor := "until stopped with Ctrl-C"
	if options.Count > 0 {
		waitingFor = "for " + wording.Count(options.Count, "client")
	}
	combine := wantReport && options.Count != 1 && (format == formatHTML || format == formatMarkdown)
	var parts []output.Part

	// Several clients as JSON are JSON Lines.
	asLines := format == formatJSON && options.Count != 1

	// Each report is printed as soon as it is ready (or kept, to combine).
	printed := 0
	lastClient := ""
	printReport := func(report *netreport.Client) error {
		printed++
		lastClient = report.Client.IPAddress
		judgeClient(securityPolicy, report)
		record := results.NewClientRecord(report, origin, site)
		if err := dest.save(record); err != nil {
			return err
		}
		if !wantReport {
			name := report.Client.IPAddress + " port " + report.Client.Port.String()
			brief := output.BriefClient(subjects, report)
			// As for servers: the summary in full when one client was
			// asked for, and a line each in a list of several.
			if options.Count == 1 {
				writeBrief(dest.messages(), name, brief)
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
		return errors.Join(writeRecord(w, record, format, compact || asLines), w.Close())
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
		dest.afterScan(notes, printed, one, site, wantReport)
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

// judgeClient judges what one client offered. What it offered came from
// outside, so a fault here must not end the listening: it becomes a problem
// in that client's report.
func judgeClient(securityPolicy *policy.Policy, report *netreport.Client) {
	if fault := crash.Catch(func() { judge.Client(securityPolicy, report) }); fault != nil {
		report.Problems = append(report.Problems, fault.Error())
		report.Trust = securityPolicy.Trust()
		report.Verdicts = &judgement.Verdicts{Policy: securityPolicy.Info()}
	}
}
