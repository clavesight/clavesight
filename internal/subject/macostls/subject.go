// Package macostls is the subject of macOS's own TLS (see package subject):
// the TLS that Safari and most Mac apps use, and the LibreSSL behind macOS's
// curl and openssl.
//
// Neither is a file that the disk search could find, as macOS keeps its
// libraries in one shared cache. Left out, they would make a Mac look better
// than it is: with only its SSH found, and that ready, it would be "PQC
// safe". What they can do is known from the version of macOS (package
// catalogue), which every record has, so nothing is collected or saved, and
// a record from an earlier Clavesight gets the answer too.
package macostls

import (
	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
)

// Name is the subject's name.
const Name = "macos-tls"

// Subject is macOS's own TLS as a subject. It holds nothing.
type Subject struct{}

var (
	_ subject.Host    = Subject{}
	_ subject.Stacked = Subject{}
)

func (Subject) Name() string { return Name }

// ReadinessAnswer is empty: the parts count towards the TLS answer, which
// is worked out with the libraries' (see subject.Stacked).
func (Subject) ReadinessAnswer() subject.MachineAnswer { return subject.MachineAnswer{} }

// Present is whether the machine is a Mac.
func (Subject) Present(report *hostreport.Report) bool { return report.Machine.OS == "darwin" }

// Collect does nothing: the version of macOS is in the report already.
func (Subject) Collect(*hostreport.Report, string, *subject.Workspace) {}

// Readiness gives no parts: see Stacks.
func (Subject) Readiness(*hostreport.Report) []hostreport.PQPart { return nil }

// Stacks gives a part for each of the two. They have no file whose use could
// be seen, so both always count: any Mac can use either at any time.
func (s Subject) Stacks(report *hostreport.Report) []subject.StackPart {
	if !s.Present(report) {
		return nil
	}
	version := report.Machine.OSVersion
	on := "this macOS" // when its version could not be read
	if version != "" {
		on = "macOS " + version
	}

	apps := hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: catalogue.AppleTLS, What: catalogue.AppleTLS}
	switch has, known := catalogue.AppleTLSHasMLKEM(version); {
	case !known:
		apps.NotKnown("the version of macOS could not be read: Mac apps offer X25519MLKEM768 from macOS 26")
	case has:
		apps.Ready(on + " offers X25519MLKEM768 for apps that use its TLS")
	default:
		apps.NotReady("Mac apps offer X25519MLKEM768 only from macOS 26, and this is " + on)
	}

	libreSSL := hostreport.PQPart{Protocol: hostreport.AnswerTLS, Name: catalogue.AppleLibreSSL, What: catalogue.AppleLibreSSL}
	if catalogue.AppleLibreSSLHasNoMLKEM(version) {
		libreSSL.NotReady("the LibreSSL in " + on + " is too old for ML-KEM, which needs LibreSSL 4.3")
	} else {
		libreSSL.NotKnown("Clavesight does not know which LibreSSL " + on + " has: ML-KEM needs 4.3")
	}
	return subject.Settings([]hostreport.PQPart{apps, libreSSL})
}

// Judge does nothing: the policy has no rule for the version of macOS.
func (Subject) Judge(*hostreport.Report, subject.Classifier, subject.HostFindings) {}

// Draw writes nothing: the parts are rows of the TLS section.
func (Subject) Draw(*hostreport.Report, *judgement.Report, *hostreport.PQReadiness, subject.Drawing) {
}

// AddToCBOM adds nothing: the CBOM has the machine and its macOS version.
func (Subject) AddToCBOM(*hostreport.Report, subject.CBOM) {}
