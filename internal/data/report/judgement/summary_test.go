package judgement

import "testing"

// TestOverall: the key exchange decides first, and the policy decides whether
// a classical certificate will do.
func TestOverall(t *testing.T) {
	standard, strict := Trust{}.WithCertificates(true), Trust{}.WithCertificates(false)
	for _, c := range []struct{ keyExchange, certificate, standard, strict string }{
		{NoPQ, ProofPostQuantum, KeyExchangeNotReady, KeyExchangeNotReady},
		{EncryptionOptional, ProofPostQuantum, KeyExchangeNotReady, KeyExchangeNotReady},
		{ClassicalPreferred, ProofClassical, KeyExchangeNotReady, KeyExchangeNotReady},
		{PQInSome, ProofClassical, KeyExchangeNotReady, KeyExchangeNotReady},
		{Unknown, ProofPostQuantum, Unknown, Unknown},
		{PQWithFallback, ProofClassical, Ready, CertificateNotReady},
		{PQWithFallback, ProofBoth, Ready, Ready},
		{PQOnly, ProofPostQuantum, Ready, Ready},
		{PQOnly, ProofNotChecked, Ready + " (certificate not checked)", Unknown + " (certificate not checked)"},
		{PQOnly, Unknown, Ready + " (certificate not checked)", Unknown + " (certificate not checked)"},
		{PQInAll, ProofSome, Ready, CertificateNotReady},
		{PQInAll, ProofNoneFound, Ready, Ready},
		{PQOnly, "", Ready, Ready},
	} {
		for trust, want := range map[*Trust]string{&standard: c.standard, &strict: c.strict} {
			got := trust.Summarise(Line{State: c.keyExchange}, "Certificate", Line{State: c.certificate}).Status.String()
			if got != want {
				t.Errorf("%s and %s (classical allowed %v): got %q, want %q", c.keyExchange, c.certificate, trust.AllowsClassicalCertificates(), got, want)
			}
		}
	}
}
