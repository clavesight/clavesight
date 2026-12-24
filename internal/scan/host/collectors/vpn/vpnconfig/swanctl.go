package vpnconfig

// This file reads strongSwan's swanctl.conf, the way strongSwan has been
// set up since 5.2 (the older ipsec.conf is in ipsecconf.go).
//
// The file is a tree of sections:
//
//	connections {
//	    site-b {
//	        version = 2
//	        proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768
//	        children { net { esp_proposals = aes256gcm16 } }
//	    }
//	}
//
// "#" starts a comment, "include PATTERN" reads other files where it
// stands (the default file has "include conf.d/*.conf"), and a section can
// copy the settings of others: "site-b : connections.template { ... }".
// Each connection's IKE version and proposals (default "default", strongSwan's
// built-in list) are what matter here. Without a version, a connection starts
// IKEv2 but accepts IKEv1 too (strongSwan 6.0.6 lists it as "IKEv1/2").

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/subject/vpn/ikeproposal"
)

// IKEConnection is one IPsec connection from strongSwan's or Libreswan's
// settings.
type IKEConnection struct {
	Software string // "strongSwan" or "Libreswan"
	Name     string
	File     string // the file the connection is in

	// IKEVersion is "IKEv2", "IKEv1", or "IKEv1 or IKEv2" when the
	// connection also accepts IKEv1.
	IKEVersion string

	// Proposals is the IKE proposals value as written, "" if not set (the
	// software's default proposals apply), and ProposalsFile the file it
	// is set in (it may be inherited from another section or file).
	Proposals     string
	ProposalsFile string
	// AddsDefault is true when strongSwan adds its default proposals to
	// the ones written (ipsec.conf without "!").
	AddsDefault bool
	Parsed      []ikeproposal.Proposal

	// ESPProposals are the ESP proposals as written, for the record. They
	// do not change the answer: the keys of the IPsec traffic are derived
	// from the IKE exchange's keys.
	ESPProposals []string
}

// swanSection is one section of a strongswan.conf-style file.
type swanSection struct {
	name      string
	settings  map[string]string
	files     map[string]string // the file each setting came from
	templates []string          // sections to copy settings from ("a.b")
	children  []*swanSection
}

func newSwanSection(name string) *swanSection {
	return &swanSection{name: name, settings: map[string]string{}, files: map[string]string{}}
}

// find gives the child section of that name, or nil.
func (s *swanSection) find(name string) *swanSection {
	for _, c := range s.children {
		if c.name == name {
			return c
		}
	}
	return nil
}

// child finds or makes the child section of that name: a section written
// twice (in two files) is one section.
func (s *swanSection) child(name string) *swanSection {
	for _, c := range s.children {
		if c.name == name {
			return c
		}
	}
	c := newSwanSection(name)
	s.children = append(s.children, c)
	return c
}

// SwanctlResult is what was found in one swanctl.conf.
type SwanctlResult struct {
	Path        string
	Connections []IKEConnection
	// NotRead names files or folders that exist but could not be read
	// (usually because only root may), so connections may be missing.
	NotRead []string
}

// ReadSwanctl reads the swanctl.conf at path (under root, for scanning a
// mounted disk). It returns nil if there is no such file.
func ReadSwanctl(root, path string) *SwanctlResult {
	result := &SwanctlResult{Path: path}
	tree := newSwanSection("")
	err := readSwanFile(root, path, tree, result, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	connections := tree.child("connections")
	for _, c := range connections.children {
		connection := IKEConnection{Software: "strongSwan", Name: c.name, IKEVersion: "IKEv1 or IKEv2"}
		connection.File = c.files["@"]
		if version, _ := lookup(tree, c, "version"); version == "1" {
			connection.IKEVersion = "IKEv1"
		} else if version == "2" {
			connection.IKEVersion = "IKEv2"
		}
		connection.Proposals, connection.ProposalsFile = lookup(tree, c, "proposals")
		connection.Parsed = ikeproposal.ParseStrongSwan(connection.Proposals)
		children := c.find("children")
		if children == nil {
			children = newSwanSection("children")
		}
		for _, child := range children.children {
			if esp, _ := lookup(tree, child, "esp_proposals"); esp != "" {
				connection.ESPProposals = append(connection.ESPProposals, esp)
			}
		}
		result.Connections = append(result.Connections, connection)
	}
	return result
}

// lookup gives a section's setting, or else that of the sections it copies
// (in order, and theirs in turn), with the file it was set in.
func lookup(tree, s *swanSection, key string) (value, file string) {
	return lookupCopied(tree, s, key, map[*swanSection]bool{})
}

func lookupCopied(tree, s *swanSection, key string, seen map[*swanSection]bool) (string, string) {
	if seen[s] { // sections may name each other
		return "", ""
	}
	seen[s] = true
	if value, set := s.settings[key]; set {
		return value, s.files[key]
	}
	for _, template := range s.templates {
		section := tree
		for _, name := range strings.Split(template, ".") {
			if section = section.find(name); section == nil {
				break
			}
		}
		if section == nil {
			continue
		}
		if value, file := lookupCopied(tree, section, key, seen); value != "" {
			return value, file
		}
	}
	return "", ""
}

// readSwanFile reads one file into the tree, starting in section start.
func readSwanFile(root, path string, start *swanSection, result *SwanctlResult, depth int) error {
	data, err := regularfile.Read(filepath.Join(root, path))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			result.NotRead = append(result.NotRead, path)
		}
		return err
	}
	stack := []*swanSection{start}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(withoutComment(line))
		for line != "" {
			current := stack[len(stack)-1]
			switch {
			case line == "}" || strings.HasPrefix(line, "}"):
				if len(stack) > 1 {
					stack = stack[:len(stack)-1]
				}
				line = strings.TrimSpace(line[1:])
			case strings.HasPrefix(line, "include ") || strings.HasPrefix(line, "include\t"):
				if depth < 16 {
					pattern := strings.Trim(strings.TrimSpace(line[len("include"):]), `"`)
					includeSwan(root, path, pattern, current, result, depth)
				}
				line = ""
			case strings.Contains(line, "=") && (!strings.Contains(line, "{") || strings.Index(line, "=") < strings.Index(line, "{")):
				key, value, _ := strings.Cut(line, "=")
				key = strings.TrimSpace(key)
				// A section on one line ("peer { version = 1 }") ends
				// the value at its closing brace.
				line = ""
				if end := closingBrace(value); end >= 0 {
					value, line = value[:end], strings.TrimSpace(value[end:])
				}
				value = strings.Trim(strings.TrimSpace(value), `"`)
				current.settings[key] = value
				current.files[key] = path
			case strings.Contains(line, "{"):
				header, rest, _ := strings.Cut(line, "{")
				name, templates, _ := strings.Cut(header, ":")
				section := current.child(strings.TrimSpace(name))
				if _, seen := section.files["@"]; !seen {
					section.files["@"] = path
				}
				for _, template := range strings.Split(templates, ",") {
					if template = strings.TrimSpace(template); template != "" {
						section.templates = append(section.templates, template)
					}
				}
				stack = append(stack, section)
				line = strings.TrimSpace(rest)
			default:
				line = "" // not understood: left alone
			}
		}
	}
	return nil
}

// includeSwan reads the files an include line names, in name order. A name
// that is not complete is under the folder of the file holding the line.
func includeSwan(root, from, pattern string, section *swanSection, result *SwanctlResult, depth int) {
	if !strings.HasPrefix(pattern, "/") {
		pattern = filepath.Join(filepath.Dir(from), pattern)
	}
	folder := filepath.Dir(pattern)
	if _, err := os.ReadDir(filepath.Join(root, folder)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		result.NotRead = append(result.NotRead, folder)
		return
	}
	matches, _ := filepath.Glob(filepath.Join(root, pattern))
	sort.Strings(matches)
	for _, match := range matches {
		readSwanFile(root, withoutRoot(root, match), section, result, depth+1)
	}
}

// closingBrace gives where a "}" outside quotes is, or -1.
func closingBrace(text string) int {
	quoted := false
	for i, r := range text {
		switch {
		case r == '"':
			quoted = !quoted
		case r == '}' && !quoted:
			return i
		}
	}
	return -1
}

// withoutComment removes a "#" comment that is not inside quotes.
func withoutComment(line string) string {
	quoted := false
	for i, r := range line {
		switch {
		case r == '"':
			quoted = !quoted
		case r == '#' && !quoted:
			return line[:i]
		}
	}
	return line
}

// withoutRoot turns a path found under root back into the machine's own
// path ("/mnt/disk/etc/x" with root "/mnt/disk" is "/etc/x").
func withoutRoot(root, path string) string {
	if root == "" || root == "/" {
		return path
	}
	return "/" + strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(path, filepath.Clean(root))), "/")
}
