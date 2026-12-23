package ike

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

// TestClientAnswers has a client of each kind. The summary's word and the
// readiness answer must fit each other.
func TestClientAnswers(t *testing.T) {
	const curve, kem = 31, 36 // Curve25519 and ML-KEM-768
	list := func(ids ...int) []ikereport.AlgorithmReport {
		algorithms := []ikereport.AlgorithmReport{}
		for _, id := range ids {
			algorithms = append(algorithms, ikereport.DescribeKeyExchange(id))
		}
		return algorithms
	}
	round := func(optional bool, ids ...int) []ikereport.AdditionalKeyExchange {
		return []ikereport.AdditionalKeyExchange{{Round: 1, Algorithms: list(ids...), Optional: optional}}
	}
	type proposals = []ikereport.ClientProposal
	yes, no, unknown := hostreport.ReadyYes, hostreport.ReadyNo, hostreport.ReadyUnknown
	for _, c := range []struct {
		name         string
		version      string
		proposals    proposals
		word, answer string
		says         string // part of the answer's reason
	}{
		{"ML-KEM required", "IKEv2", proposals{{KeyExchange: list(curve), AdditionalKeyExchanges: round(false, kem)}}, judgement.PQOnly, yes, "offers ML-KEM-768"},
		{"ML-KEM alone, first", "IKEv2", proposals{{KeyExchange: list(kem)}}, judgement.PQOnly, yes, "offers ML-KEM-768"},
		{"ML-KEM optional", "IKEv2", proposals{{KeyExchange: list(curve), AdditionalKeyExchanges: round(true, kem)}}, judgement.PQWithFallback, yes, ""},
		{"an additional round that may be classical", "IKEv2", proposals{{KeyExchange: list(curve), AdditionalKeyExchanges: round(false, kem, curve)}}, judgement.PQWithFallback, yes, ""},
		{"ML-KEM first in one list", "IKEv2", proposals{{KeyExchange: list(kem, curve)}}, judgement.PQWithFallback, yes, ""},
		{"classical first in one list", "IKEv2", proposals{{KeyExchange: list(curve, kem)}}, judgement.ClassicalPreferred, yes, ""},
		{"a classical proposal first", "IKEv2", proposals{{KeyExchange: list(curve)}, {KeyExchange: list(kem)}}, judgement.ClassicalPreferred, yes, ""},
		{"a classical round first", "IKEv2", proposals{{KeyExchange: list(curve), AdditionalKeyExchanges: round(false, curve)}, {KeyExchange: list(kem)}}, judgement.ClassicalPreferred, yes, ""},
		{"no ML-KEM", "IKEv2", proposals{{KeyExchange: list(curve)}}, judgement.NoPQ, no, "offers no ML-KEM"},
		{"IKEv1", "IKEv1", nil, judgement.NoPQ, no, "IKEv1, which has no"},
		{"a damaged message", "IKEv2", nil, judgement.Unknown, unknown, "could not be read"},
		{"not IKE", "", nil, judgement.Unknown, unknown, "could not be read"},
	} {
		report := &netreport.Client{IKE: &ikereport.ClientReport{Version: c.version, Proposals: c.proposals}}
		if got := (ClientSubject{}).Summary(report).KeyExchange; got.State != c.word {
			t.Errorf("%s: %q, want %q", c.name, got, c.word)
		}
		if got := (ClientSubject{}).Readiness(report); got.Answer != c.answer || !strings.Contains(got.Why, c.says) {
			t.Errorf("%s: answer %q (%s), want %q with %q", c.name, got.Answer, got.Why, c.answer, c.says)
		}
	}
	if got := (ClientSubject{}).Problems(&netreport.Client{}); got != nil {
		t.Errorf("another protocol's client has problems %q", got)
	}
}

// TestOnlyOnce: an algorithm of several proposals is listed once; the same
// name with another number, or the other way round, is another algorithm.
func TestOnlyOnce(t *testing.T) {
	a := func(name string, id int) ikereport.AlgorithmReport {
		return ikereport.AlgorithmReport{Name: name, ID: id}
	}
	got := onlyOnce([]ikereport.AlgorithmReport{a("A", 1), a("B", 2)}, []ikereport.AlgorithmReport{a("A", 1), a("A", 2), a("C", 1), a("B", 2), a("C", 1)})
	if len(got) != 4 || got[2].Name != "A" || got[2].ID != 2 || got[3].Name != "C" {
		t.Errorf("%+v", got)
	}
}
