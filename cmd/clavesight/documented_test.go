package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	// documentedCommand finds a command in a line of a page's code block:
	// Clavesight by any of the names the pages use, at the start of the line
	// or after sudo, a pipe or "=" (PowerShell).
	documentedCommand = regexp.MustCompile(`(?:^\s*|sudo |\| |= )(?:\.[/\\])?clavesight(?:\.exe|-linux-amd64|-windows-amd64\.exe)? (.*)$`)
	commandWord       = regexp.MustCompile(`"[^"]*"|'[^']*'|[^\s"']+`)
)

// commandArguments gives the arguments of a documented command: its words up
// to a comment, a redirection or the next command.
func commandArguments(line string) []string {
	var args []string
	for _, word := range commandWord.FindAllString(line, -1) {
		if strings.HasPrefix(word, "#") || word == ">" || word == "|" || word == "&" || word == "&&" || word == `\` || word == ";" {
			break
		}
		args = append(args, strings.Trim(word, `"'`))
	}
	return args
}

// parses says what is wrong with a command line, without running it.
func parses(args []string) error {
	root := newRootCommand()
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	command, rest, err := root.Find(args)
	if err != nil {
		return err
	}
	command.InitDefaultHelpFlag()
	if err := command.ParseFlags(rest); err != nil {
		return err
	}
	words := command.Flags().Args()
	if err := command.ValidateArgs(words); err != nil {
		return err
	}
	// A scan's host and port are checked as it starts.
	targets := command.Flags().Lookup("targets")
	help, _ := command.Flags().GetBool("help")
	version, _ := command.Flags().GetBool("version")
	if targets != nil && !targets.Changed && !help && !version {
		_, _, err = hostAndPort(words)
	}
	return err
}

// Every command in the guides must be one the program takes, so that a
// changed command or option cannot leave a page behind.
func TestDocumentedCommands(t *testing.T) {
	pages, err := filepath.Glob("../../docs/*.md")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, path := range append(pages, "../../README.md", "../../SECURITY.md") {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		inBlock := false
		for number, line := range strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				inBlock = !inBlock
				continue
			}
			found := documentedCommand.FindStringSubmatch(line)
			if !inBlock || found == nil {
				continue
			}
			checked++
			if err := parses(commandArguments(found[1])); err != nil {
				t.Errorf("%s line %d: %s: %v", path, number+1, strings.TrimSpace(line), err)
			}
		}
	}
	if checked < 50 {
		t.Errorf("only %d commands found in the pages: is the pattern still right?", checked)
	}
}

// The check itself refuses what the program would.
func TestParses(t *testing.T) {
	for _, line := range []string{"-report html example.com 443", "report --sni x", "example.com", "host now"} {
		if parses(strings.Fields(line)) == nil {
			t.Errorf("%q was accepted", line)
		}
	}
	for _, line := range []string{"example.com 443 --format html", "scan --targets t.txt", "--version", "completion bash", "report"} {
		if err := parses(strings.Fields(line)); err != nil {
			t.Errorf("%q: %v", line, err)
		}
	}
	if !slices.Equal(commandArguments(`-save "a b.jsonl" host 443 > out # note`), []string{"-save", "a b.jsonl", "host", "443"}) {
		t.Error("the words of a command line are read wrongly")
	}
}
