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
//	vpn.example.com 1194 openvpn-key=/etc/keys/vpn.key
//	vpn2.example.com 1194 openvpn-key="C:\Keys\Head Office\ta.key"
//	slow.example.com 443 timeout=30s
//	vpn.example.com 7443 redirect-check=on
//	www.example.com 443 quic-check=off
//
// A setting given on the line (protocol=, sni=, site=, openvpn-key=,
// timeout=, redirect-check=, quic-check=) overrides the command-line flag
// (-protocol, -sni, -site, -openvpn-key, -timeout, -redirect-check,
// -quic-check) for that target only. timeout= is a length of time such as
// 10s or 1m30s, more than zero; redirect-check= is auto, on or off;
// quic-check= is on or off. A value with spaces in it is put in double quotes.
// openvpn-key= is for OpenVPN servers that use tls-auth or tls-crypt, each of
// which has its own key file; a relative path is from the folder clavesight
// is run in. Each key file is read once, before any scanning starts, so a
// wrong path is reported at once, with its line number. site=
// names the network the target is in, so that reused private addresses
// (10.0.0.5 in London and 10.0.0.5 in Leeds) are kept apart in the results
// file; see the results package.
//
// "-targets -" reads the list from standard input. The file cannot be
// nmap's XML output: turn that into a list first with "clavesight
// nmap-to-list", read it, and scan the list (see nmapcmd.go).

import (
	"bufio"
	"bytes"
	"fmt"
	"github.com/clavesight/clavesight/internal/util/crash"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/scan/scanner"
	"github.com/clavesight/clavesight/internal/subject/openvpn"
)

// target is one line of a targets file.
type target struct {
	Line       int // line number, for error messages
	Host       string
	Port       string
	Protocol   string // "" means: use the -protocol flag
	ServerName string // "" means: use the -sni flag
	Site       string // "" means: use the -site flag

	// Timeout is from timeout=; 0 means: use the -timeout flag.
	Timeout time.Duration
	// RedirectCheck is from redirect-check= (auto, on or off); "" means:
	// use the -redirect-check flag.
	RedirectCheck string
	// QUICCheck is from quic-check= (on or off); "" means: use the
	// -quic-check flag.
	QUICCheck string

	// OpenVPNKeyFile is the path from openvpn-key= and OpenVPNKey the key
	// read from it (loadTargetKeys). "" and nil mean: use the -openvpn-key flag.
	OpenVPNKeyFile string
	OpenVPNKey     *openvpn.Key
}

// readTargets reads a targets file, or standard input if path is "-".
func readTargets(path string) ([]target, error) {
	name := path
	var input io.Reader
	if path == "-" {
		name, input = "standard input", os.Stdin
	} else {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		input = file
	}
	targets, err := readTargetsFrom(input, name)
	if err != nil {
		return nil, err
	}
	if err := loadTargetKeys(targets, name); err != nil {
		return nil, err
	}
	return targets, nil
}

// loadTargetKeys reads the key file named by each target's openvpn-key=,
// once for each distinct path however many lines use it, so that a wrong
// path or a damaged file is found before any scanning starts. name is the
// list's name, for error messages. The key itself is never shown.
func loadTargetKeys(targets []target, name string) error {
	loaded := map[string]*openvpn.Key{}
	for i, t := range targets {
		if t.OpenVPNKeyFile == "" {
			continue
		}
		key, done := loaded[t.OpenVPNKeyFile]
		if !done {
			var err error
			key, err = openvpn.LoadKey(t.OpenVPNKeyFile)
			if err != nil {
				return fmt.Errorf("%s line %d: openvpn-key=%s: %v", name, t.Line, t.OpenVPNKeyFile, err)
			}
			loaded[t.OpenVPNKeyFile] = key
		}
		targets[i].OpenVPNKey = key
	}
	return nil
}

// readTargetsFrom reads the list described at the top of this file. Input
// that starts with "<" (after any spaces, or the invisible "byte order mark"
// some Windows tools put at the start of a file) is nmap's XML output, or
// some other XML: it is refused, with a pointer to "clavesight nmap-to-list".
func readTargetsFrom(input io.Reader, name string) ([]target, error) {
	// Look at the start without taking it out of the reader, so the list
	// is read from the very beginning (and the line numbers in error
	// messages stay right).
	reader := bufio.NewReaderSize(input, 64*1024)
	start, _ := reader.Peek(64 * 1024) // less, if the input is shorter
	start = bytes.TrimPrefix(start, []byte(byteOrderMark))
	start = bytes.TrimLeft(start, " \t\r\n")
	if bytes.HasPrefix(start, []byte("<")) {
		return nil, fmt.Errorf("%s looks like XML (nmap's output?), not a list of targets. clavesight no longer scans nmap's output directly: "+
			"turn it into a list first with \"clavesight nmap-to-list %s > targets.txt\", read the list, then scan it with -targets", name, name)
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
		// Split the line into fields. A # that is not in quotes starts a
		// comment, so a blank or comment-only line has no fields.
		fields, err := splitFields(strings.TrimPrefix(lines.Text(), byteOrderMark))
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %v", name, number, err)
		}
		if len(fields) == 0 {
			continue
		}

		// The fields are the address part and the settings.
		address := []string{}
		t := target{Line: number}
		for _, field := range fields {
			setting, value, isSetting := strings.Cut(field, "=")
			switch {
			case !isSetting:
				address = append(address, field)
			case setting == "protocol":
				// Checked now, so that a misspelling is not found only when
				// this line's turn comes, after the lines before it.
				if value != "" && !slices.Contains(scanner.AllProtocols(), value) {
					return nil, fmt.Errorf("%s line %d: unknown protocol %q (use one of: %s)", name, number, value, strings.Join(scanner.AllProtocols(), ", "))
				}
				t.Protocol = value
			case setting == "sni":
				t.ServerName = value
			case setting == "site":
				t.Site = value
			case setting == "openvpn-key":
				if value == "" {
					return nil, fmt.Errorf("%s line %d: openvpn-key= needs the path of a key file", name, number)
				}
				t.OpenVPNKeyFile = value
			case setting == "timeout":
				timeout, err := time.ParseDuration(value)
				if err != nil || timeout <= 0 {
					return nil, fmt.Errorf("%s line %d: timeout= needs a length of time above zero, such as 10s or 1m30s, not %q", name, number, value)
				}
				t.Timeout = timeout
			case setting == "redirect-check":
				switch value {
				case scanner.RedirectAuto, scanner.RedirectOn, scanner.RedirectOff:
					t.RedirectCheck = value
				default:
					return nil, fmt.Errorf("%s line %d: redirect-check= must be auto, on or off, not %q", name, number, value)
				}
			case setting == "quic-check":
				switch value {
				case scanner.QUICCheckOn, scanner.QUICCheckOff:
					t.QUICCheck = value
				default:
					return nil, fmt.Errorf("%s line %d: quic-check= must be on or off, not %q", name, number, value)
				}
			default:
				return nil, fmt.Errorf("%s line %d: unknown setting %q (use protocol=, sni=, site=, openvpn-key=, timeout=, redirect-check= or quic-check=)", name, number, setting)
			}
		}
		// A key does nothing for any other protocol: say so, as a typo.
		if t.OpenVPNKeyFile != "" && t.Protocol != "" && t.Protocol != openvpn.Name {
			return nil, fmt.Errorf("%s line %d: openvpn-key= is for OpenVPN servers, but protocol=%s is set", name, number, t.Protocol)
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

// targetOptions returns the options for scanning one target: the settings
// from the command line, with any the target's own line gives on top.
func targetOptions(template scanner.Options, t target) scanner.Options {
	options := template
	options.Host, options.Port = t.Host, t.Port
	if t.Protocol != "" {
		options.Protocol = t.Protocol
	}
	if t.ServerName != "" {
		options.ServerName = t.ServerName
	}
	if t.OpenVPNKey != nil {
		options.OpenVPNKey = t.OpenVPNKey
	}
	if t.Timeout > 0 {
		options.Timeout = t.Timeout
	}
	if t.RedirectCheck != "" {
		options.RedirectCheck = t.RedirectCheck
	}
	if t.QUICCheck != "" {
		options.QUICCheck = t.QUICCheck
	}
	return options
}

// splitFields splits a line at spaces and tabs, except that text in double
// quotes stays together and loses its quotes, so a value can hold spaces:
// openvpn-key="C:\Program Files\OpenVPN\ta.key" is one field. A # outside
// quotes starts a comment, which is dropped.
func splitFields(line string) ([]string, error) {
	fields := []string{}
	field := strings.Builder{}
	inField, inQuotes := false, false
scan:
	for _, r := range line {
		switch {
		case r == '#' && !inQuotes:
			break scan
		case r == '"':
			inQuotes, inField = !inQuotes, true
		case (r == ' ' || r == '\t') && !inQuotes:
			if inField {
				fields = append(fields, field.String())
				field.Reset()
				inField = false
			}
		default:
			field.WriteRune(r)
			inField = true
		}
	}
	if inQuotes {
		return nil, fmt.Errorf("a double quote is not closed")
	}
	if inField {
		fields = append(fields, field.String())
	}
	return fields, nil
}

// scanTargets scans every target, at most parallel at a time. template
// holds the settings from the command line; each target's own settings
// override them. Each result is passed to done as soon as it is ready
// (report, or err if the scan could not start), with the target's place
// in the list (0 for the first), so results that finish out of order can
// be put back in the list's order. done is never called by two scans at
// once, so it can print and save without mixing them up.
func scanTargets(targets []target, template scanner.Options, parallel int, done func(int, target, *netreport.Server, error)) {
	work := make(chan int) // each target's place in the list
	var finished sync.WaitGroup
	var oneAtATime sync.Mutex

	for worker := 0; worker < parallel; worker++ {
		finished.Add(1)
		go func() {
			defer finished.Done()
			for place := range work {
				t := targets[place]
				report, err := scanOne(targetOptions(template, t))

				oneAtATime.Lock()
				done(place, t, report, err)
				oneAtATime.Unlock()
			}
		}()
	}

	for place := range targets {
		work <- place
	}
	close(work)
	finished.Wait()
}

// scan is scanner.Scan. (A variable so that a test can make it fail.)
var scan = scanner.Scan

// scanOne scans one target of a list. A fault in the scanner becomes that
// target's error, and the rest of the list is still scanned.
func scanOne(options scanner.Options) (report *netreport.Server, err error) {
	if fault := crash.Catch(func() { report, err = scan(options) }); fault != nil {
		return nil, fault
	}
	return report, err
}

// targetName writes a target for messages, for example "example.com port 443".
func targetName(t target) string {
	host := t.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + " port " + t.Port
}
