package main

// "clavesight host": a scan of the machine clavesight runs on (see package
// hostscan).
//
//	clavesight host                          save to clavesight.jsonl, print a summary
//	clavesight host --format text            also print the full report (or markdown,
//	                                         html, json, cbom)
//	clavesight host --save results.jsonl     save to another results file
//	clavesight host --no-save                save nothing
//	clavesight host --skip-path /srv/share   leave a folder out of the search
//	clavesight host --include-caches         search caches too
//	clavesight host --probe-services         also connect to listening services
//	clavesight host --debug-privilege        on Windows, look into more processes

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge"
	"github.com/clavesight/clavesight/internal/render/output"
	"github.com/clavesight/clavesight/internal/scan/host/hostscan"
	"github.com/clavesight/clavesight/internal/scan/machineid"
)

// hostMemoryTarget is the memory Go is asked to stay under during a host
// scan, so that it frees finished data sooner. It is not a cap: a scan that
// needs more gets it. A scan of a desktop with two browsers peaked at about
// 480 MB without it and 285 MB with it, in the same time.
const hostMemoryTarget = 256 << 20

// setMemoryTarget sets hostMemoryTarget, unless the user has chosen their
// own with GOMEMLIMIT, which Go has then applied already.
func setMemoryTarget() {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(hostMemoryTarget)
	}
}

// hostOptions are the options of "clavesight host".
type hostOptions struct {
	printOptions
	saveOptions

	searchPath, skipPath         string
	includeCaches, probeServices bool
	debugPrivilege               bool
}

// hostCommand makes "clavesight host".
func hostCommand() *cobra.Command {
	o := &hostOptions{}
	command := &cobra.Command{
		Use:   "host",
		Short: "Scan this machine",
		Long: "Report on the machine Clavesight runs on: its cryptographic libraries,\n" +
			"packages, FIPS mode, crypto policy, OpenSSL settings and Java; on Windows also\n" +
			"SChannel's settings, Windows' cryptography and installed programs. It also\n" +
			"searches all local disks for bundled copies and programs, which can take\n" +
			"minutes: leave large data folders out with --skip-path FOLDER.",
		Example: "  clavesight host\n" +
			"  clavesight host --format html > web01.html",
		Args: noArguments("host scans this machine and takes no host or port"),
	}
	command.RunE = func(command *cobra.Command, _ []string) error { return o.run(command) }

	flags := newFlags(command)
	o.printOptions.addTo(flags, fullHelp, formatHelp)
	o.saveOptions.addTo(flags, "the `NAME` of the network this machine is in, saved with the result",
		"the `NAME` to give this machine, not its host name (for cloned virtual machines)")
	flags.StringVar(&o.searchPath, "search-path", "", "search only these `FOLDERS` (separated by commas), not the whole machine")
	flags.StringVar(&o.skipPath, "skip-path", "", "do not search these `FOLDERS` (separated by commas)")
	flags.BoolVar(&o.includeCaches, "include-caches", false, "search caches too, which are left out by default")
	flags.BoolVar(&o.probeServices, "probe-services", false, "also connect to the services listening here, to see what they accept (shows in their logs)")
	flags.BoolVar(&o.debugPrivilege, "debug-privilege", false, "Windows: switch the debug privilege on, to read the programs of the system and other users (security software may notice)")
	return command
}

// run checks the options and scans this machine.
func (o *hostOptions) run(command *cobra.Command) error {
	setMemoryTarget()
	if o.debugPrivilege && runtime.GOOS != "windows" {
		return errors.New("--debug-privilege is for Windows only")
	}
	searchPaths := pathList(o.searchPath)
	// Named but empty, as an unset variable in a script leaves it, is not a
	// request to search the whole machine.
	if command.Flags().Changed("search-path") && len(searchPaths) == 0 {
		return errors.New("--search-path needs a folder")
	}
	// A mistyped folder would be a search of nothing, and an answer that looks
	// like one about the machine's software.
	for _, folder := range searchPaths {
		if _, err := os.Stat(folder); errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("--search-path: there is no %s", folder)
		}
	}
	skipPaths := pathList(o.skipPath)
	if err := o.printOptions.check("clavesight host", scanFormats); err != nil {
		return err
	}
	securityPolicy, err := o.loadPolicy()
	if err != nil {
		return err
	}
	// Find a results file that cannot be written now, not after the
	// minutes a disk search can take.
	dest, err := o.destination(o.wanted(), command.Flags().Changed("save"))
	if err != nil {
		return err
	}

	// The same machine identity as the results file uses, so the report
	// and the saved record agree.
	origin := machineid.ThisMachine(o.machine)
	options := hostscan.Options{
		MachineName:     o.machine,
		MachineID:       origin.ID,
		MachineIDSource: origin.IDSource,
		SearchPaths:     searchPaths,
		SkipPaths:       skipPaths,
		IncludeCaches:   o.includeCaches,
		ProbeServices:   o.probeServices,
		DebugPrivilege:  o.debugPrivilege,
	}
	report := scanShowingProgress(options)
	judge.Host(subjects, securityPolicy, report)
	record := results.NewHostRecord(report, origin, o.site)

	var failed error
	notes := dest.messages()
	if o.wanted() {
		w := newReportWriter(o.format, report.Machine.HostName)
		if err := errors.Join(writeRecord(w, record, o.format, o.compact), w.Close()); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			failed = errReported
		}
		notes = stderr // standard output holds the report
	} else {
		writeBrief(notes, report.Machine.HostName, output.BriefHost(subjects, report))
	}
	if report.Machine.Administrator.IsNo() {
		fmt.Fprintln(notes, notAdministrator(runtime.GOOS))
	}
	if err := dest.save(record); err != nil {
		failed = errReported
	}
	dest.afterScan(notes, 1, report.Machine.HostName, o.site, o.wanted())
	return failed
}

// scanShowingProgress scans the machine, showing how far it has got if a
// person is watching (progress.go).
func scanShowingProgress(options hostscan.Options) *hostreport.Report {
	if watched() {
		progress := startProgress(time.Second)
		defer progress.finish()
		options.Progress = progress
	}
	return hostscan.Scan(options)
}

// pathList splits a comma-separated list of folders. A relative path means
// one under the current folder, so each is made absolute.
func pathList(list string) []string {
	paths := []string{}
	for _, path := range strings.Split(list, ",") {
		if path = strings.TrimSpace(path); path == "" {
			continue
		}
		if absolute, err := filepath.Abs(path); err == nil {
			path = absolute
		}
		paths = append(paths, path)
	}
	return paths
}

// notAdministrator is what a host scan run without administrator rights says
// after its summary, so that nobody has to find it out from the report. It
// names the account to use, not a way of becoming it: there are several.
func notAdministrator(system string) string {
	account, how := "root", "as root"
	if system == "windows" {
		account, how = "administrator", "as administrator"
	}
	return "\nSome things could not be seen without " + account + " rights. For a fuller answer, run the same command " + how + "."
}
