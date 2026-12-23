package mssql

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// tlsWith is the report of a TLS 1.3 server that accepts these groups.
func tlsWith(groups ...string) *tlsreport.Report {
	report := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}}}
	for _, name := range groups {
		_, primitives, _ := tlsreport.GroupByName(name)
		report.KeyExchange.TLS13Groups = append(report.KeyExchange.TLS13Groups, tlsreport.GroupReport{Name: name, Primitives: primitives})
	}
	report.KeyExchange.TLS13GroupsPreference = tlsreport.PreferenceServer
	return report
}

// TestBothWaysOfStartingTLS: a server is ready only if both its ways are, and
// partly if only one is. With one way, that one decides.
func TestBothWaysOfStartingTLS(t *testing.T) {
	ready, notReady, unknown := tlsWith("X25519MLKEM768"), tlsWith("x25519"), &tlsreport.Report{}
	for _, c := range []struct {
		name          string
		usual, strict *tlsreport.Report
		want          string
		summary       string // how the key exchange line starts
	}{
		{"both ready", ready, ready, hostreport.ReadyYes, "PQ only"},
		{"only the usual way", ready, notReady, hostreport.ReadyPartly, "PQ only"},
		{"only the strict way", notReady, ready, hostreport.ReadyPartly, "No PQ"},
		{"neither", notReady, notReady, hostreport.ReadyNo, "No PQ"},
		{"neither known", unknown, unknown, hostreport.ReadyUnknown, "Unknown"},
		{"no, and not known", notReady, unknown, hostreport.ReadyNo, "No PQ"},
		{"no strict way, ready", ready, nil, hostreport.ReadyYes, "PQ only"},
		{"no strict way, not ready", notReady, nil, hostreport.ReadyNo, "No PQ"},
		{"strict only, ready", nil, ready, hostreport.ReadyYes, "PQ only"},
		{"strict only, not ready", nil, notReady, hostreport.ReadyNo, "No PQ"},
	} {
		report := &netreport.Server{TLS: c.usual, MSSQLStrict: c.strict}
		got := Subject{}.Readiness(report)
		if got.Answer != c.want {
			t.Errorf("%s: %q, want %q", c.name, got.Answer, c.want)
		}
		if both := c.usual != nil && c.strict != nil; both != (len(got.Reasons) == 2) ||
			both && (!strings.HasPrefix(got.Reasons[0], "TDS 7 mode: ") || !strings.HasPrefix(got.Reasons[1], "TDS 8 strict mode: ")) {
			t.Errorf("%s: reasons %q", c.name, got.Reasons)
		}
		if line := (Subject{}).Summary(report).KeyExchange.String(); !strings.HasPrefix(line, c.summary) {
			t.Errorf("%s: summary %q, want %q", c.name, line, c.summary)
		}
	}
}

// inventory keeps what is added to a CBOM.
type inventory struct {
	subject.CBOM // left empty: only the methods below are used
	modes        []string
	notes        []string
}

func (i *inventory) AddTLS(_ *tlsreport.Report, mode subject.TLSMode) {
	i.modes = append(i.modes, mode.RefPart+" "+mode.Label)
}
func (i *inventory) AddNotes(notes, problems []string) {
	i.notes = append(append(i.notes, notes...), problems...)
}

// TestInventory: the two ways are told apart, in the parts and the notes.
func TestInventory(t *testing.T) {
	usual, strict := tlsWith(), tlsWith()
	usual.Notes, usual.Problems = []string{"note 7"}, []string{"problem 7"}
	strict.Notes, strict.Problems, strict.Incomplete = []string{"note 8"}, []string{"problem 8"}, []string{"why"}
	modes := []string{"mssql-tds7 SQL Server TDS 7.x", "mssql-tds8-strict SQL Server strict TDS 8.0"}
	notes := []string{"SQL Server TDS 7.x: note 7", "SQL Server TDS 7.x: problem 7", "SQL Server strict TDS 8.0: note 8", "SQL Server strict TDS 8.0: problem 8"}
	for _, c := range []struct {
		report       *netreport.Server
		modes, notes []string
		incomplete   []string
	}{
		{&netreport.Server{TLS: usual, MSSQLStrict: strict}, modes, notes, []string{"why"}},
		{&netreport.Server{TLS: usual}, modes[:1], notes[:2], nil},
		{&netreport.Server{MSSQLStrict: strict}, modes[1:], notes[2:], []string{"why"}},
	} {
		got := &inventory{}
		Subject{}.AddToCBOM(c.report, got)
		if !slices.Equal(got.modes, c.modes) || !slices.Equal(got.notes, c.notes) {
			t.Errorf("parts %q, notes %q; want %q, %q", got.modes, got.notes, c.modes, c.notes)
		}
		if got := (Subject{}).Incomplete(c.report); !slices.Equal(got, c.incomplete) {
			t.Errorf("incomplete %q, want %q", got, c.incomplete)
		}
		if got := (Subject{}).Judges(c.report); got != (c.report.MSSQLStrict != nil) {
			t.Errorf("judges %v", got)
		}
	}
}

// TestCertificates: only the strict way's are this subject's.
func TestCertificates(t *testing.T) {
	report := &netreport.Server{TLS: tlsWith()}
	report.TLS.Certificates = make([]tlsreport.CertificateReport, 2)
	if got := (Subject{}).Certificates(report); len(got) != 0 {
		t.Errorf("%d, without the strict way", len(got))
	}
	report.MSSQLStrict = tlsWith()
	report.MSSQLStrict.Certificates = make([]tlsreport.CertificateReport, 1)
	if got := (Subject{}).Certificates(report); len(got) != 1 {
		t.Errorf("%d, want the strict way's one", len(got))
	}
}
