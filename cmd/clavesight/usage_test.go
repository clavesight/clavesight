package main

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// Each command takes only its own options, and a command line that would not
// do what it says is refused with exit code 2 before anything is scanned.
func TestRefusedCommandLines(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, c := range []struct {
		line string
		want string // part of the message
	}{
		// options belonging to other commands
		{"report --sni x", "unknown flag: --sni"},
		{"report --save x", "unknown flag: --save"},
		{"host --sni x", "unknown flag: --sni"},
		{"listen :0 --openvpn-key k", "--openvpn-key: open k: "},
		{"listen :0 --sni x", "unknown flag: --sni"},
		{"scan --count 2 example.com 443", "unknown flag: --count"},
		{"example.com 443 --name web01", "unknown flag: --name"},
		{"policy write --format html", "unknown flag: --format"},
		{"version --compact", "unknown flag: --compact"},
		// one dash, and short forms: there are none but -h
		{"-report html example.com 443", "choose the output with --format or --full"},
		{"-sni x example.com 443", "write it with two dashes, --sni"},
		{"-format=html example.com 443", "write it with two dashes, --format"},
		{"host -format html", "write it with two dashes, --format"},
		{"host -sni x", "unknown shorthand flag"}, // not an option of this command
		{"-listen :8443", "\"listen\" is a command"},
		{"-host", "\"host\" is a command"},
		{"-nonsense", "unknown shorthand flag"},
		{"-v", "unknown shorthand flag"},
		// combinations that would do nothing or contradict each other
		{"example.com 443 --compact", "--compact only changes"},
		{"report --format html --compact", "--compact only changes"},
		{"example.com 443 --format json --warning off", "--warning cannot be used with --format json"},
		{"report --format csv --warning fixed", "--warning cannot be used with --format csv"},
		{"report --format html --warning ofr", "not random, fixed or off"},
		{"report --format html --warning=", "--warning needs"},
		{"scan example.com 443 --parallel 2", "--parallel is used with --targets only"},
		{"scan --targets t.txt example.com 443", "not both"},
		{"host --save x --no-save", "cannot both be given"},
		{"host --save none", "use --no-save"},
		{"host --save=", "needs a file name"},
		{"host --save - --format json", "leave out --full and --format"},
		{"host --save - --full", "leave out --full and --format"},
		{"report --full --format csv", "--full gives the full reports"},
		{"report --name web01 --format csv", "cannot be CSV"},
		{"report --name=", "--name needs the name"},
		// values
		{"example.com 443 --format csv", "csv is for the overview"},
		{"example.com 443 --quic-check maybe", "--quic-check must be on or off"},
		{"example.com 443 --redirect-check maybe", "--redirect-check must be"},
		{"example.com 443 --timeout 0s", "--timeout needs"},
		{"scan --targets t.txt --parallel 0", "--parallel must be at least 1"},
		{"listen :0 --count -1", "--count cannot be negative"},
		{"listen :0 --protocol nonsense", "--protocol must be one of"},
		// the words
		{"hots", "is not a command"},
		{"scan example.com", "could not read"},
		{"scan", "give a host and a port"},
		{"--timeout 3s", "give a host and a port"},
		{"example.com --policy missing.json 443", "missing.json"},
		{"host example.com", "takes no host or port"},
		{"listen", "give the one address"},
		{"report a.jsonl b.jsonl", "one results file"},
		{"policy wrte", "use write or check"},
		{"policy check only-one", "give the policy file"},
		{"nmap-to-list", "give the nmap XML file"},
		{"example.com nonsense-port", "not a port"},
		{"example.com 99999", "not a port"},
		{"example.com 0", "not a port"},
		{"[] 443", "the host is empty"},
		{"example.com 443 --protocol nonsense", "--protocol must be one of: auto, tls"},
		{"example.com 443 --openvpn-key missing.key", "--openvpn-key: "},
		{"scan --targets missing.txt", "missing.txt"},
		{"example.com 443 --policy missing.json", "missing.json"},
		{"listen 8443", "such as :8443"},
		{"listen :0 --timeout 0s", "--timeout needs"},
		{"listen :0 --format csv", "cannot be used for listening"},
		{"listen :0 --policy missing.json", "missing.json"},
		{"listen :0 --save x --no-save", "cannot both be given"},
		{"report --format nonsense", "choose --format text, json"},
		{"report --policy missing.json", "missing.json"},
		{"policy write mine", "standard or strict"},
		{"policy write standard strict", "standard or strict"},
		{"policy check missing.json results.jsonl", "missing.json"},
		{"host --format csv", "cannot be used for clavesight host"},
		{"host --policy missing.json", "missing.json"},
		// Folders that would make the scan one of nothing, or of everything.
		{"host --search-path=", "--search-path needs a folder"},
		{"host --search-path ,", "--search-path needs a folder"},
		{"host --search-path nosuch", "there is no "},
	} {
		var code int
		message := errorOutput(t, func() { code = run(strings.Fields(c.line)) })
		if code != 2 || !strings.Contains(message, c.want) || !strings.Contains(message, "--help") {
			t.Errorf("%q: exit code %d, message %q; want 2 and %q", c.line, code, message, c.want)
		}
	}
	if files, _ := os.ReadDir("."); len(files) != 0 {
		t.Errorf("a refused command line made %d files", len(files))
	}
}

// Something that fails while doing what was asked ends with exit code 1, and
// does not send the reader to the help.
func TestFailures(t *testing.T) {
	t.Chdir(t.TempDir())
	// In this order: the scan leaves a results file behind.
	for _, c := range []struct{ line, want string }{
		{"report", "there is no clavesight.jsonl in this folder"},
		{"report missing.jsonl", "missing.jsonl"},
		{"nmap-to-list missing.xml", "missing.xml"},
		{"report --name web01 x.json", "x.json"},
		{"127.0.0.1 1", "127.0.0.1"},
		{"policy check strict missing.jsonl", "missing.jsonl"},
		{"nmap-to-list clavesight.jsonl", "not nmap's output"},
		{"listen 192.0.2.1:0", "192.0.2.1"},
		{"listen 192.0.2.1:0 --protocol ike", "192.0.2.1"},
	} {
		line, want := c.line, c.want
		var code int
		message := errorOutput(t, func() { code = run(strings.Fields(line)) })
		if code != 1 || !strings.Contains(message, want) || strings.Contains(message, "--help") {
			t.Errorf("%q: exit code %d, message %q; want 1 and %q", line, code, message, want)
		}
	}
}

// "clavesight" alone shows the commands, "host" first, and not the options of
// a scan, which the root also takes for the short form.
func TestHelp(t *testing.T) {
	help := runClavesight(t)
	at := 0
	for _, command := range []string{"host", "scan", "listen", "report", "policy", "nmap-to-list", "version", "help", "completion"} {
		found := strings.Index(help[at:], "\n  "+command+" ")
		if found < 0 {
			t.Fatalf("%q is not listed, or not in its place:\n%s", command, help)
		}
		at += found
	}
	if strings.Contains(help, "--sni") || strings.Contains(help, "--targets") {
		t.Errorf("the scan's options are in the program's help:\n%s", help)
	}
	if other := runClavesight(t, "--help"); other != help {
		t.Errorf("--help differs:\n%s", other)
	}
	if strings.Contains(help, "Aliases:") {
		t.Errorf("the program's help lists other names for itself:\n%s", help)
	}

	scan := runClavesight(t, "scan", "--help")
	wantAll(t, "scan --help", scan, "--sni NAME", "--targets FILE", "--format FORMAT", "-h, --help")
	// Help fits a terminal.
	for _, command := range [][]string{{}, {"host"}, {"scan"}, {"listen"}, {"report"}, {"policy", "check"}} {
		for _, line := range strings.Split(runClavesight(t, append(command, "--help")...), "\n") {
			if len(line) > 110 {
				t.Errorf("%v --help: a line of %d characters: %s", command, len(line), line)
			}
		}
	}
}

func TestVersion(t *testing.T) {
	version := runClavesight(t, "version")
	if option := runClavesight(t, "--version"); option != version || strings.TrimSpace(version) == "" {
		t.Errorf("version %q, --version %q", version, option)
	}
}

// Tab completion's answers reach the shell as Cobra writes them, tabs and all.
func TestCompletion(t *testing.T) {
	answers := runClavesight(t, "__complete", "ho")
	if !strings.HasPrefix(answers, "host\tScan this machine\n") {
		t.Errorf("completing \"ho\": %q", answers)
	}
	options := runClavesight(t, "__complete", "scan", "--")
	wantAll(t, "completing scan's options", options, "--format\t", "--sni\t")
	if strings.Contains(options, "`") {
		t.Errorf("backquotes in the descriptions of options:\n%s", options)
	}
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		if script := runClavesight(t, "completion", shell); !strings.Contains(script, "clavesight") {
			t.Errorf("no %s script: %.200s", shell, script)
		}
	}
}

// The short form, "net", and a server whose name is also a command.
func TestWaysToScan(t *testing.T) {
	t.Chdir(t.TempDir())
	args, address := scanArgs(t, "--no-save", "--format", "json")
	for name, prefix := range map[string][]string{"short": nil, "scan": {"scan"}, "net": {"net"}} {
		printed := runClavesight(t, append(slices.Clone(prefix), args...)...)
		if !json.Valid([]byte(printed)) {
			t.Errorf("%s: %.300s", name, printed)
		}
	}
	options := args[:len(args)-2]
	wantAll(t, "host:port", runClavesight(t, append(slices.Clone(options), address)...), `"TLS 1.3"`)
	wantAll(t, "after --", runClavesight(t, append(slices.Clone(options), "--", address)...), `"TLS 1.3"`)
}
