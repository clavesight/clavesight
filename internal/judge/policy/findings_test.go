package policy

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

func failing(primitive, reason string) Verdict {
	return judgementOf(NonCompliant, primitive, reason)
}

func judgementOf(classification, primitive, reason string) Verdict {
	return Verdict{Classification: classification, Reasons: []judgement.Reason{{Primitives: []string{primitive}, Text: reason}}}
}

// TestWeakBeforeQuantum: in a server's findings, what is weak today comes
// before what only a quantum computer breaks, whatever order they were found
// in, and each group is best first.
func TestWeakBeforeQuantum(t *testing.T) {
	f := rankedFindings([]string{"good", "middling", "poor", "good"})
	f.note("Cipher", "poor", failing("X", QuantumReason))
	f.note("Cipher", "good", failing("Y", QuantumReason))
	f.note("Version", "old", failing("V", NoPostQuantumReason))
	f.note("Cipher", "middling (in brackets)", failing("RC4", "broken"))
	f.note("Hash", "bare", Verdict{Classification: NonCompliant})
	f.note("Hash", "bare", Verdict{Classification: NonCompliant}) // said once
	f.note("Thing", "new", Verdict{Classification: NotCovered})
	f.note("Thing", "new", Verdict{Classification: NotCovered})
	f.note("Thing", "newer", Verdict{Classification: NotCovered})
	f.note("Thing", "unread", judgementOf(NotJudged, "", "not known"))
	got := f.finish()
	want := []string{
		"Cipher: middling (in brackets) (RC4: broken)",
		"Hash: bare",
		"2 ciphers: good, poor (quantum-vulnerable)",
		"Version: old (V: no post-quantum key exchange)",
	}
	if !reflect.DeepEqual(got.NonCompliant, want) {
		t.Errorf("non-compliant:\n%q\nwant\n%q", got.NonCompliant, want)
	}
	if !reflect.DeepEqual(got.NotCovered, []string{"Thing: new", "Thing: newer"}) || len(got.NotJudged) != 1 {
		t.Errorf("not covered %q, not judged %q", got.NotCovered, got.NotJudged)
	}
	if !reflect.DeepEqual(got.Notes, []string{QuantumNote}) {
		t.Errorf("notes %q", got.Notes)
	}
	plain := rankedFindings(nil)
	plain.note("Cipher", "RC4", failing("RC4", "broken"))
	if notes := plain.finish().Notes; len(notes) != 0 {
		t.Errorf("a note explains words the report does not use: %q", notes)
	}
}

// TestGroupWithoutAReason: a policy file need not give a reason, and a group
// of such findings has no empty brackets.
func TestGroupWithoutAReason(t *testing.T) {
	f := rankedFindings(nil)
	for _, name := range []string{"a", "b"} {
		f.note("Cipher", name, Verdict{Classification: NonCompliant})
	}
	if got := f.finish().NonCompliant; !reflect.DeepEqual(got, []string{"2 ciphers: a, b"}) {
		t.Errorf("got %q", got)
	}
}

// TestMachineWeakBeforeQuantum: the same for a machine, whose items count as
// weak by their own verdict or by any problem. A key that only its publisher
// can replace is a matter for later, too.
func TestMachineWeakBeforeQuantum(t *testing.T) {
	f := &hostFindings{judged: &judgement.Report{}}
	f.note("Key: a", failing("RSA", QuantumReason))
	f.note("Root: b", failing("RSA", judgement.RootKeyReason))
	f.note("Signing key: c", failing("RSA", judgement.PublisherKeyReason))
	f.note("Library: d", failing("Old", NoPostQuantumReason))
	f.note("Library: e", failing("Older", "end of life"))
	f.noteAbout("Library: e", "allows X25519", failing("X25519", QuantumReason)) // still weak
	f.noteAbout("Setting: f", "allows X25519", failing("X25519", QuantumReason))
	f.noteAbout("Setting: f", "allows SHA-1", failing("SHA-1", "deprecated"))
	f.note("Banned: g", Verdict{Classification: NonCompliant}) // a file's rule, with no reason
	f.noteAbout("Banned: h", "RC4", Verdict{Classification: NonCompliant})
	got := []string{}
	for _, line := range f.finish().NonCompliant {
		got = append(got, line[strings.Index(line, ": ")+2:][:1])
	}
	if want := []string{"e", "f", "g", "h", "a", "b", "c", "d"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	lines := strings.Join(f.nonCompliant.lines(), "\n")
	if !strings.Contains(lines, "Banned: h: RC4\n") || !strings.Contains(lines, "Banned: g\n") {
		t.Errorf("empty brackets, or none:\n%s", lines)
	}
}

func TestCommonFirstWord(t *testing.T) {
	for _, c := range []struct {
		problems []string
		want     string
	}{
		{nil, ""}, {[]string{"allows a"}, ""}, {[]string{"allows a", "allows b"}, "allows "},
		{[]string{"allows a", "uses b"}, ""}, {[]string{"word", "word"}, ""}, {[]string{"allows a", "allowsb"}, ""},
	} {
		problems := []findingProblem{}
		for _, what := range c.problems {
			problems = append(problems, findingProblem{what: what})
		}
		if got := commonFirstWord(problems); got != c.want {
			t.Errorf("%q: %q, want %q", c.problems, got, c.want)
		}
	}
}

// noting is a host subject that notes one verdict, the way it is asked to.
type noting struct {
	subject.Host
	present bool
	say     func(subject.HostFindings)
}

func (noting) Name() string                      { return "noting" }
func (n noting) Present(*hostreport.Report) bool { return n.present }
func (n noting) Judge(_ *hostreport.Report, _ subject.Classifier, f subject.HostFindings) {
	n.say(f)
}

// TestSubjectsOwnVerdicts: a subject's verdicts are kept with the machine's and
// under its own name, if it had anything at all to say.
func TestSubjectsOwnVerdicts(t *testing.T) {
	about := func(classification string) func(subject.HostFindings) {
		return func(f subject.HostFindings) { f.NoteAbout("item", "problem", Verdict{Classification: classification}) }
	}
	for name, c := range map[string]struct {
		present bool
		say     func(subject.HostFindings)
		want    bool
	}{
		"nothing":       {true, func(subject.HostFindings) {}, false},
		"absent":        {false, about(NonCompliant), false},
		"compliant":     {true, about(Compliant), false},
		"non-compliant": {true, about(NonCompliant), true},
		"not covered":   {true, about(NotCovered), true},
		"not judged":    {true, about(NotJudged), true},
		"a verdict":     {true, func(f subject.HostFindings) { f.Judge("part", "item", Verdict{Classification: Compliant}) }, true},
	} {
		p := Default(subject.Set{Hosts: []subject.Host{noting{present: c.present, say: c.say}}})
		own, found := p.JudgeHost(&hostreport.Report{}).Subjects["noting"]
		if found != c.want {
			t.Errorf("%s: kept under its name: %v, want %v", name, found, c.want)
		}
		if name == "non-compliant" && !reflect.DeepEqual(own.NonCompliant, []string{"item: problem"}) {
			t.Errorf("its own findings: %q", own.NonCompliant)
		}
	}
}

// TestNotTrustedInNetworkReports: the note at the end of a server's or a
// client's report does not recommend what the policy file distrusts, and
// findings that fail for that share a line whatever they are made of.
func TestNotTrustedInNetworkReports(t *testing.T) {
	p := distrusting(t, `"lattice": "attacked"`)
	groups := []tlsreport.GroupReport{
		{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}},
		{Name: "SecP256r1MLKEM768", Primitives: []string{"P-256", "ML-KEM-768"}},
		{Name: "x25519", Primitives: []string{"X25519"}}}
	served := judgeTLS(p, &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
		KeyExchange: tlsreport.KeyExchangeReport{TLS13Groups: groups}})
	offered := judgeClient(p, &netreport.Client{Protocol: netreport.ProtocolTLS, TLS: &tlsreport.ClientReport{Groups: groups}}, "tls")
	for name, got := range map[string]*judgement.Report{"server": served, "client": offered} {
		if len(got.Notes) != 1 || strings.Contains(got.Notes[0], "ML-KEM") {
			t.Errorf("%s: notes %q", name, got.Notes)
		}
		if !strings.Contains(strings.Join(got.NonCompliant, "\n"), "X25519MLKEM768, SecP256r1MLKEM768 (") {
			t.Errorf("%s: not one line: %q", name, got.NonCompliant)
		}
	}
}

// TestPrimitiveNamesSorted, and none of them twice.
func TestPrimitiveNamesSorted(t *testing.T) {
	names := Default(list.All()).PrimitiveNames()
	if !slices.IsSorted(names) || len(slices.Compact(slices.Clone(names))) != len(names) {
		t.Error("not sorted, or one is there twice")
	}
}
