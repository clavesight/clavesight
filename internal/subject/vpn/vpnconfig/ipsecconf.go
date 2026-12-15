package vpnconfig

// This file reads ipsec.conf, the settings file of Libreswan and the older
// way of setting up strongSwan (its "stroke" interface, still in strongSwan
// 6 but no longer switched on by default). Both use the same layout:
//
//	config setup
//	    ...
//	conn %default
//	    ike=aes_gcm256-sha2_512-dh19
//	conn site-b
//	    also=common
//	    right=192.0.2.1
//	include /etc/ipsec.d/*.conf
//
// A section starts at the beginning of a line; its settings are indented.
// A connection's settings come from itself, then the connections its
// "also=" lines name, then "conn %default". Red Hat puts the crypto policy's
// IKE proposals in "conn %default" through an include line. A connection
// with "auto=ignore" is not loaded, and is left out.
//
// The two programs read some settings differently:
//
//   - the IKE version: Libreswan uses IKEv2 unless "keyexchange=ikev1" (or
//     the older "ikev2=no"); strongSwan's default, "keyexchange=ike",
//     starts IKEv2 but accepts IKEv1 from the other side.
//   - strongSwan adds its default proposals to an ike= list unless the list
//     ends with "!".

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// IPsecConfResult is what was found in one ipsec.conf.
type IPsecConfResult struct {
	Path        string
	Software    string // "Libreswan" or "strongSwan"
	Connections []IKEConnection
	NotRead     []string
}

// ipsecSection is one "conn" section.
type ipsecSection struct {
	name     string
	file     string
	settings map[string]string
	files    map[string]string
}

// ReadIPsecConf reads the ipsec.conf at path for the software named
// ("Libreswan" or "strongSwan"). It returns nil if there is no such file.
func ReadIPsecConf(root, path, software string) *IPsecConfResult {
	result := &IPsecConfResult{Path: path, Software: software}
	sections := []*ipsecSection{}
	err := readIPsecFile(root, path, &sections, result, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	byName := map[string]*ipsecSection{}
	for _, s := range sections {
		if _, seen := byName[s.name]; !seen {
			byName[s.name] = s
		}
	}
	for _, s := range sections {
		if s.name == "%default" || byName[s.name] != s {
			continue
		}
		get := func(key string) (string, string) { return ipsecLookup(s, key, byName, 0) }
		if auto, _ := get("auto"); auto == "ignore" {
			continue
		}
		connection := IKEConnection{Software: software, Name: s.name, File: s.file}
		connection.IKEVersion = ipsecVersion(software, get)
		connection.Proposals, connection.ProposalsFile = get("ike")
		if esp, _ := get("esp"); esp != "" {
			connection.ESPProposals = []string{esp}
		}
		if software == "strongSwan" {
			strict := strings.HasSuffix(connection.Proposals, "!")
			connection.Parsed = ParseStrongSwan(strings.TrimSuffix(connection.Proposals, "!"))
			connection.AddsDefault = connection.Proposals != "" && !strict
		} else {
			connection.Parsed = ParseLibreswan(connection.Proposals)
		}
		result.Connections = append(result.Connections, connection)
	}
	return result
}

// ipsecVersion works out which IKE versions a connection uses.
func ipsecVersion(software string, get func(string) (string, string)) string {
	keyExchange, _ := get("keyexchange")
	ikev2, _ := get("ikev2")
	if software == "Libreswan" {
		switch {
		case keyExchange == "ikev1" || ikev2 == "no" || ikev2 == "never":
			return "IKEv1"
		case ikev2 == "permit" || ikev2 == "propose":
			return "IKEv1 or IKEv2" // Libreswan 3: either
		}
		return "IKEv2"
	}
	switch keyExchange {
	case "ikev1":
		return "IKEv1"
	case "ikev2":
		return "IKEv2"
	}
	return "IKEv1 or IKEv2" // "ike", the default: either is accepted
}

// ipsecLookup gives a connection's setting: its own, then from the
// connections its also= names (in order), then from conn %default.
func ipsecLookup(s *ipsecSection, key string, byName map[string]*ipsecSection, depth int) (string, string) {
	if value, set := s.settings[key]; set {
		return value, s.files[key]
	}
	if depth > 8 {
		return "", ""
	}
	for _, name := range strings.Fields(s.settings["also"]) {
		if other := byName[name]; other != nil && other != s {
			if value, file := ipsecLookup(other, key, byName, depth+1); value != "" {
				return value, file
			}
		}
	}
	if depth == 0 {
		if defaults := byName["%default"]; defaults != nil && defaults != s {
			if value, set := defaults.settings[key]; set {
				return value, defaults.files[key]
			}
		}
	}
	return "", ""
}

// readIPsecFile reads one file's sections. Settings of a section that
// carries on in another file (Red Hat's "conn %default" in the crypto
// policy file) are added to it.
func readIPsecFile(root, path string, sections *[]*ipsecSection, result *IPsecConfResult, depth int) error {
	data, err := regularfile.Read(filepath.Join(root, path))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			result.NotRead = append(result.NotRead, path)
		}
		return err
	}
	var current *ipsecSection
	for _, line := range strings.Split(string(data), "\n") {
		indented := strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
		line = strings.TrimSpace(withoutComment(line))
		if line == "" {
			continue
		}
		words := strings.Fields(line)
		switch {
		case !indented && words[0] == "include" && len(words) > 1:
			current = nil
			if depth < 16 {
				includeIPsec(root, path, words[1], sections, result, depth)
			}
		case !indented && words[0] == "conn" && len(words) > 1:
			current = findOrAddSection(sections, words[1], path)
		case !indented:
			current = nil // "config setup", "ca ...": not needed
		case current != nil && strings.Contains(line, "="):
			key, value, _ := strings.Cut(line, "=")
			key, value = strings.TrimSpace(key), strings.Trim(strings.TrimSpace(value), `"`)
			if _, set := current.settings[key]; !set || current.files[key] == path {
				current.settings[key] = value
				current.files[key] = path
			}
		}
	}
	return nil
}

// findOrAddSection gives the section of that name, made if new. Only
// "conn %default" is carried on across files; any other repeated name is
// a separate (ignored) section, as the programs refuse duplicates.
func findOrAddSection(sections *[]*ipsecSection, name, file string) *ipsecSection {
	if name == "%default" {
		for _, s := range *sections {
			if s.name == name {
				return s
			}
		}
	}
	s := &ipsecSection{name: name, file: file, settings: map[string]string{}, files: map[string]string{}}
	*sections = append(*sections, s)
	return s
}

// includeIPsec reads the files an include line names, in name order.
func includeIPsec(root, from, pattern string, sections *[]*ipsecSection, result *IPsecConfResult, depth int) {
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
		readIPsecFile(root, withoutRoot(root, match), sections, result, depth+1)
	}
}
