package main

// The command tree, built with Cobra: which commands there are, and how a
// run of one ends. Each command is defined beside what it does (scancmd.go,
// listencmd.go, hostcmd.go, reportcmd.go, policycmd.go, nmapcmd.go).

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/clavesight/clavesight/internal/util/version"
)

// A command returns an error to end with a code other than 0. A plain error
// is a mistake on the command line or in a file it names (exit code 2);
// Cobra's own, such as an unknown option, are of this kind. The other two
// end with exit code 1.

// failure is something that went wrong while doing what was asked.
type failure struct{ err error }

func (f failure) Error() string { return f.err.Error() }
func (f failure) Unwrap() error { return f.err }

// errReported ends a command whose failures have been told already, such as
// a list of servers some of which could not be scanned.
var errReported = errors.New("failed")

// run runs a command line (without the program's name) and gives the exit
// code: 0 if all went well, 1 if a scan, a report or a file failed, 2 for a
// mistake on the command line.
func run(args []string) int {
	root := newRootCommand()
	root.SetArgs(append([]string{}, args...)) // never nil: Cobra would read os.Args itself
	if len(args) > 0 && (args[0] == cobra.ShellCompRequestCmd || args[0] == cobra.ShellCompNoDescRequestCmd) {
		plainUsage(root)
	}
	command, err := root.ExecuteC()
	var went failure
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errReported):
		return 1
	case errors.As(err, &went):
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fmt.Fprintln(stderr, "error:", err)
	fmt.Fprintf(stderr, "For help, run: %s --help\n", command.CommandPath())
	return 2
}

// plainUsage takes the backquotes out of every option's description. They
// mark the name of an option's value for help ("--sni NAME"), but Cobra shows
// a description as it is written when it lists options for tab completion.
func plainUsage(command *cobra.Command) {
	command.Flags().VisitAll(func(f *pflag.Flag) { f.Usage = strings.ReplaceAll(f.Usage, "`", "") })
	for _, under := range command.Commands() {
		plainUsage(under)
	}
}

// newRootCommand builds the whole tree. A new one is made for each run, so
// that no option's value is left over from the run before.
func newRootCommand() *cobra.Command {
	// Help lists the commands in the order they are added here, with
	// "host" first: it is where someone new is most likely to start.
	cobra.EnableCommandSorting = false

	// "clavesight example.com 443" is short for "clavesight scan", so the
	// root takes the scan's options too. They are hidden from its help,
	// which is about finding the right command.
	root := scanCommand("clavesight HOST PORT")
	root.Aliases = nil // "net" is another name for "scan", not for the program
	root.Short = "Report the cryptography of servers, clients and machines"
	root.Long = "Clavesight reports the cryptography of servers, clients and machines, and\n" +
		"whether it is ready for post-quantum cryptography."
	root.Example = "  clavesight host                    scan this machine\n" +
		"  clavesight example.com 443         scan a server (short for: clavesight scan)\n" +
		"  clavesight report                  compare everything in clavesight.jsonl"
	root.Flags().VisitAll(hide)
	root.Args = cobra.ArbitraryArgs // a host and port: without this, Cobra takes them for a command
	root.DisableFlagsInUseLine = true
	scanOne := root.RunE
	root.RunE = func(command *cobra.Command, args []string) error {
		switch {
		case len(args) == 0 && command.Flags().NFlag() == 0:
			return command.Help()
		case len(args) == 1 && !strings.Contains(args[0], ":"):
			return fmt.Errorf("%q is not a command; to scan a server, give its host and port", args[0])
		}
		return scanOne(command, args)
	}
	root.SetFlagErrorFunc(explainOneDash)              // for every command under it too
	root.SilenceErrors, root.SilenceUsage = true, true // run prints the errors

	// Help and tab completion are our own text and scripts for a shell, so
	// they are written as they are: the cleaning of messages (messages.go)
	// would turn the tabs that completion needs into spaces.
	root.SetOut(standard{&os.Stdout})
	root.SetErr(stderr)
	// Pages of options are wrapped to fit a terminal.
	root.SetUsageTemplate(strings.ReplaceAll(root.UsageTemplate(), ".FlagUsages", ".FlagUsagesWrapped 100"))

	// --version, declared here so that Cobra does not also give it -v.
	root.Version = version.Full()
	root.SetVersionTemplate("{{.Version}}\n")
	root.Flags().Bool("version", false, "which version this is")

	root.AddCommand(hostCommand(), scanCommand("scan HOST PORT"), listenCommand(), reportCommand(),
		policyCommand(), nmapToListCommand(), versionCommand(), licencesCommand())
	return root
}

// explainOneDash makes the message for an option written with one dash
// ("-sni") say what to write instead. The option library reads one dash as a
// row of one-letter options, and would only say that there is no "s". Any
// other mistake keeps the library's own message.
func explainOneDash(command *cobra.Command, err error) error {
	var unknown *pflag.NotExistError
	if !errors.As(err, &unknown) || unknown.GetSpecifiedShortnames() == "" {
		return err
	}
	word, _, _ := strings.Cut(unknown.GetSpecifiedShortnames(), "=") // "-format=html"
	// -h is a real option, so of "-host" the library has taken the "h" and
	// gives "ost": try the word both ways.
	for _, name := range []string{word, "h" + word} {
		if name == "report" {
			// Up to v0.7.1 "-report html" chose the format.
			return errors.New(`unknown option -report: choose the output with --format or --full ("report", with no dash, is a command)`)
		}
		if len(name) > 1 && command.Flags().Lookup(name) != nil {
			return fmt.Errorf("unknown option -%s: write it with two dashes, --%s", name, name)
		}
		for _, other := range command.Root().Commands() {
			if other.Name() == name {
				return fmt.Errorf("unknown option -%s: %q is a command, written with no dash", name, name)
			}
		}
	}
	return err
}

// versionCommand is "clavesight version".
func versionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Show which version this is",
		Args:  noArguments("version takes no arguments"),
		RunE: func(*cobra.Command, []string) error {
			fmt.Println(version.Full())
			return nil
		},
	}
}

// exactArguments and noArguments check how many words a command was given,
// with a message that says what is wanted rather than only how many.
func exactArguments(n int, want string) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
		if len(args) != n {
			return errors.New(want)
		}
		return nil
	}
}

func noArguments(want string) cobra.PositionalArgs { return exactArguments(0, want) }
