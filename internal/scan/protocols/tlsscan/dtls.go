package tlsscan

// This file is what the DTLS scanner (protocols/dtls) needs from the TLS
// scanner. DTLS is TLS over UDP, so the same scan is run through a
// connection that translates (see protocols/dtls/conn.go), and the report is then
// renamed here: the versions are DTLS ones, and have their own building
// blocks in the policy.
//
//	TLS 1.1's twin is DTLS 1.0, TLS 1.2's is DTLS 1.2, TLS 1.3's is DTLS 1.3.
//	There is no DTLS 1.1, and no DTLS version matches TLS 1.0.

import (
	"hash"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// dtlsNames gives the DTLS name of the TLS version with each name.
var dtlsNames = map[string]string{"TLS 1.1": "DTLS 1.0", "TLS 1.2": "DTLS 1.2", "TLS 1.3": "DTLS 1.3"}

// dtlsOffers renames the versions in the problems about offers that got no answer
// ("no answer to the TLS 1.2 offer").
var dtlsOffers = strings.NewReplacer("the TLS 1.1 ", "the DTLS 1.0 ", "the TLS 1.2 ", "the DTLS 1.2 ", "the TLS 1.3 ", "the DTLS 1.3 ")

// ConvertToDTLS renames what a TLS scan, made through the DTLS translating
// connection, found: the versions, their building blocks and the cipher
// suite groups. TLS 1.0, which has no DTLS twin, is left out.
func ConvertToDTLS(report *tlsreport.Report) {
	report.ProtocolVersions = dtlsVersions(report.ProtocolVersions)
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
		nameSuitesForDTLS(report.CipherSuites[i].Suites)
	}
	for i, note := range report.Notes {
		if strings.HasPrefix(note, "TLS 1.3 signature schemes") {
			report.Notes[i] = "D" + note
		}
	}
	for i, problem := range report.Problems {
		if strings.HasPrefix(problem, "TLS 1.3 signature schemes") {
			report.Problems[i] = "D" + problem
		} else {
			report.Problems[i] = dtlsOffers.Replace(problem)
		}
	}
}

// ConvertClientToDTLS renames what was read of a DTLS client's offer, after its ClientHello
// was translated to a TLS one. A version with no DTLS twin is left out.
func ConvertClientToDTLS(report *tlsreport.ClientReport) {
	report.ProtocolVersions = dtlsVersions(report.ProtocolVersions)
	nameSuitesForDTLS(report.CipherSuites)
}

// dtlsVersions gives the DTLS twins of TLS versions.
func dtlsVersions(versions []tlsreport.VersionReport) []tlsreport.VersionReport {
	twins := []tlsreport.VersionReport{}
	for _, version := range versions {
		if name, found := dtlsNames[version.Version]; found {
			version.Version = name
			version.Primitives = []string{strings.ReplaceAll(name, " ", "-")}
			twins = append(twins, version)
		}
	}
	return twins
}

// nameSuitesForDTLS changes what the 1.3 suites say of their key exchange and
// authentication, "see TLS 1.3 groups".
func nameSuitesForDTLS(suites []tlsreport.CipherSuiteReport) {
	for i := range suites {
		suites[i].KeyExchange = strings.ReplaceAll(suites[i].KeyExchange, "TLS 1.3", "DTLS 1.3")
		suites[i].Authentication = strings.ReplaceAll(suites[i].Authentication, "TLS 1.3", "DTLS 1.3")
	}
}

// DTLSHandshakeKeys works out what decrypts a DTLS 1.3 server's handshake, from the cipher
// suite, the shared secret and the hash of the messages so far (transcript is given the hash
// to use). It is TLS 1.3's way but for the labels (RFC 9147, section 5.9).
func DTLSHandshakeKeys(suite uint16, secret []byte, transcript func(newHash func() hash.Hash) []byte) (*HandshakeKeys, error) {
	return serverHandshakeKeys(suite, secret, "dtls13", transcript)
}

// IsChaCha20 says whether a TLS 1.3 cipher suite encrypts with ChaCha20 rather than AES.
func IsChaCha20(suite uint16) bool { return suite == suiteChaCha }
