package estate

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// TestCombine has every pair of answers: how a machine's TLS, SSH and VPN
// answers become one.
func TestCombine(t *testing.T) {
	for _, c := range []struct{ a, b, want string }{
		{Yes, Yes, Yes}, {Yes, No, Partly}, {Yes, Unknown, Unknown}, {Yes, Partly, Partly}, {Yes, None, Yes},
		{No, No, No}, {No, Unknown, No}, {No, Partly, Partly}, {No, None, No},
		{Unknown, Unknown, Unknown}, {Unknown, Partly, Partly}, {Unknown, None, Unknown},
		{Partly, None, Partly}, {None, None, None}, {"", "", None}, {"", Yes, Yes},
	} {
		if got, back := combine(c.a, c.b), combine(c.b, c.a); got != c.want || back != c.want {
			t.Errorf("%q and %q: %q, the other way round %q, want %q", c.a, c.b, got, back, c.want)
		}
	}
}

// TestWorstFirst: by key exchange, then overall, then name in any case.
func TestWorstFirst(t *testing.T) {
	item := func(name, keyExchange, overall string) Item {
		return Item{Name: name, Summary: judgement.Summary{KeyExchange: judgement.Line{State: keyExchange}, Status: judgement.Line{State: overall}}}
	}
	want := []Item{
		item("z", judgement.NoPQ, judgement.KeyExchangeNotReady),
		item("y", judgement.EncryptionOptional, judgement.KeyExchangeNotReady),
		item("x", judgement.ClassicalPreferred, judgement.KeyExchangeNotReady),
		item("w", judgement.Unknown, judgement.Unknown),
		item("v", judgement.PQWithFallback, judgement.CertificateNotReady),
		item("a", judgement.PQWithFallback, judgement.Ready),
		item("B", judgement.PQWithFallback, judgement.Ready),
		item("c", judgement.PQWithFallback, judgement.Ready),
		item("d", judgement.PQOnly, judgement.Ready),
	}
	got := slices.Clone(want)
	slices.Reverse(got)
	worstFirst(got)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
	if counts := CountWords(got, OverallWords, OverallOf); !reflect.DeepEqual(counts, []int{3, 1, 1, 4}) {
		t.Errorf("the overall counts are %v", counts)
	}
	if counts := CountWords(got, KeyExchangeWords, KeyExchangeOf); !reflect.DeepEqual(counts, []int{1, 1, 1, 1, 4, 1}) {
		t.Errorf("the key exchange counts are %v", counts)
	}
}

// TestEveryListIsWorstFirst: servers, clients, machines and images alike.
func TestEveryListIsWorstFirst(t *testing.T) {
	image := func(name, tls string) hostreport.ImageReadiness {
		return hostreport.ImageReadiness{Name: name, Answers: hostreport.NewAnswers(hostreport.AnswerTLS, tls), Parts: []hostreport.PQPart{
			{Protocol: hostreport.AnswerTLS, What: "OpenSSL", PostQuantum: tls, Why: "tried", Path: "/lib/libssl.so"}}}
	}
	host := func(name, tls string, images ...hostreport.ImageReadiness) results.Record {
		return results.Record{Kind: results.KindHost, MachineID: name, Host: &hostreport.Report{Machine: hostreport.Machine{HostName: name},
			PQReadiness: &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, tls), Images: images}}}
	}
	client := func(address, group, primitive string) results.Record {
		return results.Record{Kind: results.KindClient, Client: &netreport.Client{Client: netreport.ClientAddress{IPAddress: address}, Protocol: netreport.ProtocolTLS,
			TLS: &tlsreport.ClientReport{Groups: []tlsreport.GroupReport{{Name: group, Primitives: []string{primitive}}}}}}
	}
	report := Build(list.All(),
		[]results.Record{server("a.example", "", netreport.Server{TLS: tlsReport("TLS 1.3", "X25519MLKEM768", "ML-KEM-768")}), server("b.example", "", netreport.Server{TLS: tlsReport("TLS 1.2", "", "")})},
		[]results.Record{client("192.0.2.1", "X25519MLKEM768", "ML-KEM-768"), client("192.0.2.2", "x25519", "X25519")},
		[]results.Record{host("a", hostreport.ReadyYes, image("a", hostreport.ReadyYes), image("b", hostreport.ReadyNo)), host("b", hostreport.ReadyNo)}, nil, "r")
	for name, items := range map[string][]Item{"servers": report.Servers, "clients": report.Clients, "machines": report.Machines, "images": report.Images} {
		if len(items) != 2 || items[0].KeyExchange() != judgement.NoPQ || items[1].Answer != Yes {
			t.Errorf("%s: %+v", name, items)
		}
	}
	if got := report.Images[0]; !strings.Contains(strings.Join(got.Reasons, ""), "TLS: OpenSSL: tried (/lib/libssl.so)") || got.Service != "on a" {
		t.Errorf("the image: %+v", got)
	}
}

// TestMachineReasons: what is in use comes first, and each reason says who uses
// the software and where it is.
func TestMachineReasons(t *testing.T) {
	part := func(name, use string) hostreport.PQPart {
		return hostreport.PQPart{Protocol: hostreport.AnswerTLS, What: name, PostQuantum: hostreport.ReadyNo, Why: "too old", Path: "/lib/" + name, Use: use, Programs: []string{"prog"}}
	}
	inside := part("e", "")
	inside.In = "a container"
	aside := hostreport.PQPart{Protocol: hostreport.AnswerDisk, What: "LUKS", PostQuantum: hostreport.ReadyYes, Why: "no public key"}
	record := results.Record{Kind: results.KindHost, Host: &hostreport.Report{Machine: hostreport.Machine{HostName: "box"},
		Running: &hostreport.RunningPrograms{Complete: true},
		PQReadiness: &hostreport.PQReadiness{Answers: hostreport.NewAnswers(hostreport.AnswerTLS, hostreport.ReadyNo),
			Parts: []hostreport.PQPart{part("d", hostreport.UseNotSeen), inside, part("c", hostreport.UseLinked), part("b", hostreport.UseRunning), part("a", hostreport.UseListening), aside}}}}
	want := []string{
		"TLS: a: too old (/lib/a) [in use: prog]",
		"TLS: b: too old (/lib/b) [in use: prog]",
		"TLS: c: too old (/lib/c) [no running program uses it, but installed software links to it: prog]",
		"TLS: e: too old (/lib/e) in a container",
		"TLS: d: too old (/lib/d) [on disk, not running]",
	}
	if got := Build(list.All(), nil, nil, []results.Record{record}, nil, "r").Machines[0].Reasons; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}

	// Ready: what makes it so is the reason, but not a disk, which counts
	// towards nothing.
	record.Host.PQReadiness.Answers = hostreport.NewAnswers(hostreport.AnswerTLS, hostreport.ReadyYes)
	good := part("a", hostreport.UseRunning)
	good.PostQuantum, good.Why = hostreport.ReadyYes, "has ML-KEM"
	record.Host.PQReadiness.Parts = []hostreport.PQPart{good, aside}
	if got := Build(list.All(), nil, nil, []results.Record{record}, nil, "r").Machines[0].Reasons; len(got) != 1 || !strings.Contains(got[0], "has ML-KEM") {
		t.Errorf("a ready machine: %q", got)
	}

	// No readiness at all: a file from a version that had none.
	record.Host.PQReadiness = nil
	old := Build(list.All(), nil, nil, []results.Record{record}, nil, "r").Machines[0]
	if old.Answer != Unknown || old.Summary.Certificate.State != Unknown || len(old.Reasons) != 1 || !strings.Contains(old.Reasons[0], "older version") {
		t.Errorf("an old record: %+v", old)
	}
}

// TestJudgedWith: the policy and what it does not trust come from whichever
// kind of record there is.
func TestJudgedWith(t *testing.T) {
	info := &policyinfo.Info{Name: "mine"}
	trust := judgement.NewTrust([]policyinfo.Untrusted{{Name: "lattice", Reason: "weakened"}})
	verdicts := &judgement.Verdicts{Policy: info}
	for name, record := range map[string]results.Record{
		"server": {Kind: results.KindServer, SavedAt: time.Now(), Server: &netreport.Server{Trust: trust, Verdicts: verdicts}},
		"client": {Kind: results.KindClient, SavedAt: time.Now(), Client: &netreport.Client{Trust: trust, Verdicts: verdicts}},
		"host":   {Kind: results.KindHost, SavedAt: time.Now(), Host: &hostreport.Report{Trust: trust, Verdicts: &judgement.Report{Policy: info}}},
	} {
		one := map[string][]results.Record{name: {record}}
		report := Build(list.All(), one["server"], one["client"], one["host"], nil, "r")
		if report.Policy != info || len(report.DoNotTrust) != 1 {
			t.Errorf("%s: policy %v, not trusted %v", name, report.Policy, report.DoNotTrust)
		}
	}
	// One that was not judged is passed over.
	unjudged := results.Record{Kind: results.KindServer, Server: &netreport.Server{}}
	client := results.Record{Kind: results.KindClient, Client: &netreport.Client{Verdicts: verdicts}}
	if got := Build(list.All(), []results.Record{unjudged}, []results.Record{client}, nil, nil, "r").Policy; got != info {
		t.Errorf("after a record with no verdicts: %v", got)
	}
}
