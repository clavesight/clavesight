package tlsscan

// This file is what the DTLS scanner (protocols/dtlsscan) needs from the TLS
// scanner. DTLS is TLS over UDP, so the same scan is run through a
// connection that translates (see dtlsscan/conn.go), and the report is then
// renamed here: the versions are DTLS ones, and have their own building
// blocks in the policy.
//
//	TLS 1.1's twin is DTLS 1.0, TLS 1.2's is DTLS 1.2, TLS 1.3's is DTLS 1.3.
//	There is no DTLS 1.1, and no DTLS version matches TLS 1.0.

import "strings"

// dtlsNames gives the DTLS name of the TLS version with each name.
var dtlsNames = map[string]string{"TLS 1.1": "DTLS 1.0", "TLS 1.2": "DTLS 1.2", "TLS 1.3": "DTLS 1.3"}

// dtlsPrimitives are the building blocks of the DTLS versions. DTLS 1.0 and
// 1.2 are also named by the Windows settings, so the policy knows them.
var dtlsPrimitives = []string{"DTLS-1.0", "DTLS-1.2", "DTLS-1.3"}

// ConvertToDTLS renames what a TLS scan, made through the DTLS translating
// connection, found: the versions, their building blocks and the cipher
// suite groups. TLS 1.0, which has no DTLS twin, is left out.
func ConvertToDTLS(report *Report) {
	versions := []VersionReport{}
	for _, version := range report.ProtocolVersions {
		name, found := dtlsNames[version.Version]
		if !found {
			continue
		}
		version.Version = name
		version.Primitives = []string{strings.ReplaceAll(name, " ", "-")}
		versions = append(versions, version)
	}
	report.ProtocolVersions = versions
	if f := report.SessionFeatures; f != nil {
		f.TestedWith = dtlsNames[f.TestedWith]
		f.OCSPTestedWith = dtlsNames[f.OCSPTestedWith]
	}
	for i := range report.CipherSuites {
		if name, found := dtlsNames[report.CipherSuites[i].Version]; found {
			report.CipherSuites[i].Version = name
		}
		// The 1.3 suites point to the groups and signature schemes lists
		// ("see TLS 1.3 groups"): those are DTLS lists here.
		for j := range report.CipherSuites[i].Suites {
			suite := &report.CipherSuites[i].Suites[j]
			suite.KeyExchange = strings.ReplaceAll(suite.KeyExchange, "TLS 1.3", "DTLS 1.3")
			suite.Authentication = strings.ReplaceAll(suite.Authentication, "TLS 1.3", "DTLS 1.3")
		}
	}
	for i, note := range report.Notes {
		if strings.HasPrefix(note, "TLS 1.3 signature schemes") {
			report.Notes[i] = "D" + note
		}
	}
	for i, problem := range report.Problems {
		if strings.HasPrefix(problem, "TLS 1.3 signature schemes") {
			report.Problems[i] = "D" + problem
		}
	}
}
