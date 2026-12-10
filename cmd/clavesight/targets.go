package main

// This file handles -targets: scanning a list of servers from a file,
// several at a time (-parallel).
//
// The file has one target per line, written as on the command line, with
// optional settings after it:
//
//	# Comments start with #; blank lines are ignored.
//	www.example.com 443
//	mail.example.com:587 protocol=smtp
//	192.0.2.10 443 sni=www.example.com
//	[2001:db8::1]:22
//	10.0.0.5 443 site=london
//
// A setting given on the line (protocol=, sni=, site=) overrides the
// command-line flag (-protocol, -sni, -site) for that target only. site=
// names the network the target is in, so that reused private addresses
// (10.0.0.5 in London and 10.0.0.5 in Leeds) are kept apart in the results
// file; see the results package.
//
// The file can also be nmap's XML output (nmap -oX), which is recognised
// by its start ("<"); see nmap.go. "-targets -" reads the list, in either
// form, from standard input, so nmap's output can be piped straight in.

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/clavesight/scanner"
)

// target is one line of a targets file.
type target struct {
	Line       int // line number, for error messages
	Host       string
	Port       string
	Protocol   string // "" means: use the -protocol flag
	ServerName string // "" means: use the -sni flag
	Site       string // "" means: use the -site flag
}

// readTargets reads a targets file, or standard input if path is "-".
func readTargets(path string) ([]target, error) {
	if path == "-" {
		return readTargetsFrom(os.Stdin, "standard input")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readTargetsFrom(file, path)
}

// readTargetsFrom reads targets in either form: nmap's XML output, which
// starts with "<" (after any spaces, or the invisible "byte order mark"
// some Windows tools put at the start of a file), or the list described
// at the top of this file.
func readTargetsFrom(input io.Reader, name string) ([]target, error) {
	// Look at the start without taking it out of the reader, so whichever
	// form it is gets read from the very beginning (and the line numbers
	// in error messages stay right).
	reader := bufio.NewReaderSize(input, 64*1024)
	start, _ := reader.Peek(64 * 1024) // less, if the input is shorter
	start = bytes.TrimPrefix(start, []byte(byteOrderMark))
	start = bytes.TrimLeft(start, " \t\r\n")
	if bytes.HasPrefix(start, []byte("<")) {
		return parseNmapXML(reader, name)
	}
	return parseTargets(reader, name)
}

// byteOrderMark is an invisible character that some Windows tools (such
// as Notepad and PowerShell) put at the very start of a text file.
const byteOrderMark = "\uFEFF"

// parseTargets reads targets, one per line (see the top of this file).
// name is the file's name, for error messages.
func parseTargets(reader io.Reader, name string) ([]target, error) {
	targets := []target{}
	lines := bufio.NewScanner(reader)
	for number := 1; lines.Scan(); number++ {
		line := strings.TrimSpace(strings.TrimPrefix(lines.Text(), byteOrderMark))
		if comment := strings.Index(line, "#"); comment >= 0 {
			line = strings.TrimSpace(line[:comment])
		}
		if line == "" {
			continue
		}

		// Split the line into the address part and the settings.
		address := []string{}
		t := target{Line: number}
		for _, field := range strings.Fields(line) {
			setting, value, isSetting := strings.Cut(field, "=")
			switch {
			case !isSetting:
				address = append(address, field)
			case setting == "protocol":
				t.Protocol = value
			case setting == "sni":
				t.ServerName = value
			case setting == "site":
				t.Site = value
			default:
				return nil, fmt.Errorf("%s line %d: unknown setting %q (use protocol=, sni= or site=)", name, number, setting)
			}
		}
		host, port, err := hostAndPort(address)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %v", name, number, err)
		}
		t.Host, t.Port = host, port
		targets = append(targets, t)
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%s has no targets in it", name)
	}
	return targets, nil
}

// scanTargets scans every target, at most parallel at a time. template
// holds the settings from the command line; each target's own settings
// override them. Each result is passed to done as soon as it is ready
// (report, or err if the scan could not start). done is never called by
// two scans at once, so it can print and save without mixing them up.
func scanTargets(targets []target, template scanner.Options, parallel int, done func(target, *scanner.Report, error)) {
	work := make(chan target)
	var finished sync.WaitGroup
	var oneAtATime sync.Mutex

	for worker := 0; worker < parallel; worker++ {
		finished.Add(1)
		go func() {
			defer finished.Done()
			for t := range work {
				options := template
				options.Host, options.Port = t.Host, t.Port
				if t.Protocol != "" {
					options.Protocol = t.Protocol
				}
				if t.ServerName != "" {
					options.ServerName = t.ServerName
				}
				report, err := scanner.Scan(options)

				oneAtATime.Lock()
				done(t, report, err)
				oneAtATime.Unlock()
			}
		}()
	}

	for _, t := range targets {
		work <- t
	}
	close(work)
	finished.Wait()
}

// targetName writes a target for messages, for example "example.com port 443".
func targetName(t target) string {
	host := t.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + " port " + t.Port
}
