package java

// This file checks what Java's settings still allow. Java has no list of
// what is allowed, only lists of what is refused:
//
//   - jdk.tls.disabledAlgorithms: refused in TLS connections;
//   - jdk.certpath.disabledAlgorithms: refused in certificate chains.
//
// Each entry names an algorithm, optionally with limits, for example
// "TLSv1", "DH keySize < 1024", "SHA1 jdkCA & usage TLSServer" (SHA-1
// refused only in chains to the CAs shipped with Java, for TLS servers).
//
// Each check below looks for one known weakness in those lists. It is
// "disabled" if an entry refuses it completely, "partly disabled" if an
// entry refuses it only in some uses (it is still allowed in others), and
// "allowed" otherwise. Whatever is not fully disabled is classified by the
// policy through the check's primitives.

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
)

// The check results.
const (
	Disabled       = "disabled"
	PartlyDisabled = "partly disabled"
	Allowed        = "allowed"
)

// The two settings checked.
const (
	tlsSetting      = "jdk.tls.disabledAlgorithms"
	certPathSetting = "jdk.certpath.disabledAlgorithms"
)

// entry is one item of a disabled-algorithms list: the algorithm, and
// any limits after it ("keySize < 1024", "usage TLSServer").
type entry struct {
	algorithm string
	limits    string
}

// list is a parsed disabled-algorithms setting.
type list []entry

// parseList reads the items of a setting.
func parseList(items []string) list {
	l := list{}
	for _, item := range items {
		algorithm, limits, _ := strings.Cut(item, " ")
		l = append(l, entry{algorithm: algorithm, limits: strings.TrimSpace(limits)})
	}
	return l
}

// fully says whether one of the names is refused without limits.
// allowedLimits are limits that still count as complete for this check
// (for example "usage HandshakeSignature" for a handshake check).
func (l list) fully(names []string, allowedLimits ...string) bool {
	for _, e := range l {
		for _, name := range names {
			if !strings.EqualFold(e.algorithm, name) {
				continue
			}
			if e.limits == "" {
				return true
			}
			for _, limits := range allowedLimits {
				if strings.EqualFold(e.limits, limits) {
					return true
				}
			}
		}
	}
	return false
}

// limited lists the entries for a name that have limits (partial
// refusals), as written.
func (l list) limited(name string) []string {
	found := []string{}
	for _, e := range l {
		if strings.EqualFold(e.algorithm, name) && e.limits != "" {
			found = append(found, e.algorithm+" "+e.limits)
		}
	}
	return found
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

// hybridRefusal says what jdk.tls.disabledAlgorithms refuses that stops TLS
// from offering X25519MLKEM768, the only post-quantum group Java 27 offers by
// default (the other two hybrid groups have to be asked for): the group
// itself, every group of its kind ("KEM"), or TLS 1.3, which alone has it. ""
// means nothing does. Refusing X25519, XDH or ML-KEM does not refuse the group,
// nor does an entry with limits ("usage TLSServer"): all checked with Java 27.
func hybridRefusal(tlsDisabled []string) string {
	refused := parseList(tlsDisabled)
	switch {
	case refused.fully([]string{catalogue.HybridGroup, "KEM"}):
		return catalogue.HybridGroup
	case refused.fully([]string{"TLSv1.3"}):
		return "TLS 1.3, which " + catalogue.HybridGroup + " needs"
	}
	return ""
}

// keySizeLimit matches "keySize < 2048" or "keySize <= 2047".
var keySizeLimit = regexp.MustCompile(`^keySize\s*(<=|<)\s*(\d+)$`)

// minimumKeySize gives the smallest key size of an algorithm that is not
// refused: 2048 for "RSA keySize < 2048". 0 means no size limit is set.
func (l list) minimumKeySize(name string) int {
	minimum := 0
	for _, e := range l {
		if !strings.EqualFold(e.algorithm, name) {
			continue
		}
		match := keySizeLimit.FindStringSubmatch(e.limits)
		if match == nil {
			continue
		}
		size, _ := strconv.Atoi(match[2])
		if match[1] == "<=" {
			size++
		}
		if size > minimum {
			minimum = size
		}
	}
	return minimum
}

// javaRSASuites are the TLS_RSA cipher suites Java enables unless they
// are refused (as listed by "java -XshowSettings:security:tls" for Red
// Hat's Java 21 on RHEL 9).
var javaRSASuites = []string{
	"TLS_RSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_AES_128_GCM_SHA256",
	"TLS_RSA_WITH_AES_256_CBC_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA256",
	"TLS_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA",
}

// runChecks runs every check on the two settings, as in force.
func runChecks(tlsDisabled, certPathDisabled []string) []settingreport.Check {
	tls, certPath := parseList(tlsDisabled), parseList(certPathDisabled)
	checks := []settingreport.Check{}

	// simple adds a check that one of the names refuses completely.
	simple := func(name, setting string, l list, primitives []string, names ...string) {
		status := Allowed
		if l.fully(names) {
			status = Disabled
		}
		checks = append(checks, settingreport.Check{Name: name, Setting: setting, Primitives: primitives, Status: status})
	}
	// keySize adds a check that keys under a size are refused.
	keySize := func(name, setting string, l list, primitives []string, algorithm string, needed int) {
		check := settingreport.Check{Name: name, Setting: setting, Primitives: primitives, Status: Allowed}
		switch minimum := l.minimumKeySize(algorithm); {
		case l.fully([]string{algorithm}) || minimum >= needed:
			check.Status = Disabled
		case minimum > 0:
			check.Detail = "only keys under " + strconv.Itoa(minimum) + " bits are refused"
		}
		checks = append(checks, check)
	}

	// TLS connections.
	simple("SSL 3.0", tlsSetting, tls, []string{"SSL-3.0"}, "SSLv3")
	simple("TLS 1.0", tlsSetting, tls, []string{"TLS-1.0"}, "TLSv1")
	simple("TLS 1.1", tlsSetting, tls, []string{"TLS-1.1"}, "TLSv1.1")
	// RSA key exchange: refused by "TLS_RSA_*", or (as RHEL 10's crypto
	// policy does) by naming each TLS_RSA suite Java would otherwise use.
	rsa := settingreport.Check{Name: "RSA key exchange (TLS_RSA_* cipher suites)", Setting: tlsSetting, Primitives: []string{"RSA-key-transport"}, Status: Allowed}
	named := []string{}
	for _, suite := range javaRSASuites {
		if tls.fully([]string{suite}) {
			named = append(named, suite)
		}
	}
	switch {
	case tls.fully([]string{"TLS_RSA_*"}) || len(named) == len(javaRSASuites):
		rsa.Status = Disabled
	case len(named) > 0:
		rsa.Status = PartlyDisabled
		rsa.Detail = "refused only for: " + strings.Join(named, ", ")
	}
	checks = append(checks, rsa)
	simple("Static ECDH key exchange", tlsSetting, tls, []string{"ECDH-static"}, "ECDH")
	anonymous := settingreport.Check{Name: "Anonymous key exchange", Setting: tlsSetting, Primitives: []string{"anonymous"}, Status: Allowed}
	if tls.fully([]string{"anon"}) || (tls.fully([]string{"DH_anon"}) && tls.fully([]string{"ECDH_anon"})) {
		anonymous.Status = Disabled
	}
	checks = append(checks, anonymous)
	keySize("Diffie-Hellman groups under 2048 bits", tlsSetting, tls, []string{"FFDH-1024"}, "DH", 2048)

	// SHA-1 signatures in the TLS handshake: refused by "SHA1", or by
	// both the RSA and ECDSA forms (by either of their names).
	sha1Handshake := settingreport.Check{Name: "SHA-1 handshake signatures", Setting: tlsSetting, Primitives: []string{"SHA-1"}, Status: Allowed}
	handshake := "usage HandshakeSignature"
	if tls.fully([]string{"SHA1"}, handshake) ||
		(tls.fully([]string{"SHA1withRSA", "rsa_pkcs1_sha1"}, handshake) && tls.fully([]string{"SHA1withECDSA", "ecdsa_sha1"}, handshake)) {
		sha1Handshake.Status = Disabled
	}
	checks = append(checks, sha1Handshake)

	// Certificate chains.
	sha1Certificates := settingreport.Check{Name: "SHA-1 certificate signatures", Setting: certPathSetting, Primitives: []string{"SHA-1"}, Status: Allowed}
	switch partial := certPath.limited("SHA1"); {
	case certPath.fully([]string{"SHA1"}) || (certPath.fully([]string{"SHA1withRSA"}) && certPath.fully([]string{"SHA1withECDSA"})):
		sha1Certificates.Status = Disabled
	case len(partial) > 0:
		sha1Certificates.Status = PartlyDisabled
		sha1Certificates.Detail = "refused only for: " + strings.Join(partial, "; ")
	}
	checks = append(checks, sha1Certificates)
	simple("MD5 certificate signatures", certPathSetting, certPath, []string{"MD5"}, "MD5", "MD5withRSA")
	keySize("RSA certificate keys under 2048 bits", certPathSetting, certPath, []string{"RSA-1024"}, "RSA", 2048)
	keySize("EC certificate keys under 256 bits", certPathSetting, certPath, []string{"P-224"}, "EC", 256)
	return checks
}
