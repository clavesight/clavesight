package java

// This file reads a Java installation's security settings, java.security,
// the way Java itself does, to find the settings that are really in force.
//
// java.security is a Java "properties" file (see properties.go). Two things can
// add more files on top (later values win):
//
//   - Java 24 and later allow "include <file>" lines (before, "include" was a
//     setting like any other). Red Hat's Java 25 uses this to bring in the
//     crypto policy:
//
//     include redhat/${redhat.crypto-policies}/crypto-policies.properties
//
//     which (with the variable unset) leads to
//     /etc/crypto-policies/back-ends/java.config, then to the FIPS
//     settings if the system is in FIPS mode.
//   - Red Hat's older Java (8, 11, 17, 21) has its own switch,
//     security.useSystemPropertiesFile=true, which loads java.config after
//     java.security, and after the file a program was started with, so that
//     the crypto policy wins over both (checked with Red Hat's Java 21).
//
// What a program changes when it starts (-Djava.security.properties=…,
// -Dredhat.crypto-policies=false) cannot be seen from the files.

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// cryptoPolicyFile is the crypto policy's settings for Java (RHEL family).
const cryptoPolicyFile = "/etc/crypto-policies/back-ends/java.config"

// securityFiles are where java.security is kept, relative to the Java
// installation: Java 9 and later, Java 8's JRE, Java 8's JDK.
var securityFiles = []string{"conf/security/java.security", "lib/security/java.security", "jre/lib/security/java.security"}

// settings are the security properties in force, and where they came from.
type settings struct {
	values map[string]string
	files  []string // every file read, in order

	// variables are what "${name}" stands for in an include line, and
	// includes says whether this Java follows such lines.
	variables map[string]string
	includes  bool

	// followsPolicy: "yes", "no", or "not applicable" (no crypto policy on
	// this machine). policyHow says how java.config is reached.
	followsPolicy string
	policyHow     string

	providers     []string
	providersNote string

	// fipsLimited: Red Hat's Java in FIPS mode, doing its cryptography
	// only in the NSS FIPS module.
	fipsLimited bool
}

// findSecurityFile gives the path of home's java.security, or "".
func findSecurityFile(locate locator, home string) string {
	for _, relative := range securityFiles {
		path := filepath.Join(home, filepath.FromSlash(relative))
		if _, err := os.Stat(locate(path)); err == nil {
			return path
		}
	}
	return ""
}

// readSettings reads home's java.security and everything it brings in.
// version is the Java's, and fipsOn says whether the system is in FIPS mode,
// which Red Hat's Java follows.
func readSettings(locate locator, home, version, securityFile string, fipsOn bool) (*settings, error) {
	s, err := readSecurityFile(locate, home, version, securityFile, fipsOn)
	if err != nil {
		return nil, err
	}
	if err := s.addCryptoPolicy(locate); err != nil {
		return nil, err
	}

	_, policyErr := os.Stat(locate(cryptoPolicyFile))
	switch {
	case s.read(cryptoPolicyFile):
		s.followsPolicy = "yes"
		if s.policyHow == "" {
			s.policyHow = "an include line in `java.security`"
		}
	case policyErr == nil:
		s.followsPolicy = "no"
	default:
		s.followsPolicy = "not applicable"
	}

	// The security providers, in order: security.provider.1, .2, … up to
	// the first missing or empty one. Red Hat's older Java swaps in its
	// fips.provider.N list when the system is in FIPS mode.
	s.providers = numberedList(s.values, "security.provider.")
	if fips := numberedList(s.values, "fips.provider."); fipsOn && len(fips) > 0 {
		s.providers = fips
		s.providersNote = "the `fips.provider` list, because the system is in FIPS mode"
	}

	// Red Hat's Java in FIPS mode puts the NSS FIPS module first (as
	// "SunPKCS11 …nss.fips.cfg" in Java 21, "SunPKCS11 …SunPKCS11-FIPS.cfg"
	// in Java 25, whose redhat/true/fips.properties sets the ordinary
	// security.provider list), and then does all its cryptography there.
	if fipsOn && len(s.providers) > 0 {
		first := strings.ToLower(s.providers[0])
		if strings.HasPrefix(first, "sunpkcs11") && strings.Contains(first, "fips") {
			s.fipsLimited = true
			if s.providersNote == "" {
				s.providersNote = "Red Hat's FIPS list, because the system is in FIPS mode"
			}
		}
	}
	// A provider's settings file is often given as
	// ${java.home}/conf/security/…; show the real folder, as Java does.
	for i, provider := range s.providers {
		s.providers[i] = strings.ReplaceAll(provider, "${java.home}", home)
	}
	return s, nil
}

// readSecurityFile reads home's java.security and what it includes, without
// what Red Hat's older switch adds (addCryptoPolicy).
func readSecurityFile(locate locator, home, version, securityFile string, fipsOn bool) (*settings, error) {
	s := &settings{values: map[string]string{}, files: []string{}, includes: catalogue.JavaFollowsIncludes(version),
		variables: map[string]string{
			"java.home":       home,
			"__redhat_fips__": strconv.FormatBool(fipsOn),
			"/":               string(filepath.Separator), // Java's own short name for it
		}}
	return s, s.load(locate, securityFile, 0)
}

// addCryptoPolicy follows Red Hat's older switch for the crypto policy, if it
// is on. It is the last step, so the policy wins over everything before it.
func (s *settings) addCryptoPolicy(locate locator) error {
	if !s.isTrue("security.useSystemPropertiesFile") || s.read(cryptoPolicyFile) {
		return nil
	}
	if _, err := os.Stat(locate(cryptoPolicyFile)); err != nil {
		return nil // no crypto policy on this machine
	}
	s.policyHow = "`security.useSystemPropertiesFile=true` in `java.security`"
	return s.load(locate, cryptoPolicyFile, 0)
}

// isTrue says whether a setting is "true", in any capitals, as Java asks.
// Anything else, or no setting, is no.
func (s *settings) isTrue(name string) bool {
	return strings.EqualFold(s.values[name], "true")
}

// read says whether a file was read.
func (s *settings) read(path string) bool {
	for _, file := range s.files {
		if file == path {
			return true
		}
	}
	return false
}

// load reads one properties file into s, following include lines.
func (s *settings) load(locate locator, path string, depth int) error {
	if depth > 10 {
		return fmt.Errorf("%s: too many nested include lines", path)
	}
	data, err := regularfile.Read(locate(path))
	if err != nil {
		return err
	}
	s.files = append(s.files, path)
	for _, p := range readProperties(string(data)) {
		if p.key != "include" || !s.includes {
			s.values[p.key] = p.value
			continue
		}
		target := filepath.FromSlash(expand(strings.TrimSpace(p.value), s.variables))
		if !filepath.IsAbs(target) && !strings.HasPrefix(target, `\`) {
			target = filepath.Join(filepath.Dir(path), target)
		}
		if err := s.load(locate, filepath.Clean(target), depth+1); err != nil {
			return err
		}
	}
	return nil
}

// expand replaces ${name} with its value; unknown names become empty, as
// in Java (Red Hat's include line relies on this: an unset
// ${redhat.crypto-policies} leads to the default choice).
func expand(text string, variables map[string]string) string {
	for {
		start := strings.Index(text, "${")
		if start < 0 {
			return text
		}
		end := strings.Index(text[start:], "}")
		if end < 0 {
			return text
		}
		name := text[start+2 : start+end]
		text = text[:start] + variables[name] + text[start+end+1:]
	}
}

// numberedList reads prefix1, prefix2, … up to the first missing or empty
// one.
func numberedList(values map[string]string, prefix string) []string {
	numbers := []int{}
	for key := range values {
		if n, err := strconv.Atoi(strings.TrimPrefix(key, prefix)); err == nil && strings.HasPrefix(key, prefix) {
			numbers = append(numbers, n)
		}
	}
	sort.Ints(numbers)
	list := []string{}
	for i, n := range numbers {
		value := strings.TrimSpace(values[prefix+strconv.Itoa(n)])
		if n != i+1 || value == "" {
			break
		}
		list = append(list, value)
	}
	return list
}

// inForce gives the items of a disabled-algorithms setting. An item
// "include <property>" stands for that property's own list, as in Java:
// Red Hat's crypto policy refuses curves with "include
// jdk.disabled.namedCurves". Includes are followed at most a few deep.
func inForce(values map[string]string, setting string) []string {
	// Java drops quotes around the whole of the list.
	value := strings.TrimSpace(values[setting])
	if len(value) > 1 && strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) {
		value = value[1 : len(value)-1]
	}
	return expandIncludes(values, splitList(value), 0)
}

func expandIncludes(values map[string]string, items []string, depth int) []string {
	expanded := []string{}
	for _, item := range items {
		word, property, _ := strings.Cut(item, " ")
		if strings.EqualFold(word, "include") && property != "" && depth < 5 {
			expanded = append(expanded, expandIncludes(values, splitList(values[property]), depth+1)...)
			continue
		}
		expanded = append(expanded, item)
	}
	return expanded
}

// splitList splits a comma-separated setting such as
// jdk.tls.disabledAlgorithms into its entries.
func splitList(value string) []string {
	entries := []string{}
	for _, entry := range strings.Split(value, ",") {
		if entry = strings.Join(strings.Fields(entry), " "); entry != "" {
			entries = append(entries, entry)
		}
	}
	return entries
}
