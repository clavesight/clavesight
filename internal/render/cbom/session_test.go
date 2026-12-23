package cbom

import (
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TestSessionFeatureProperties checks that each feature goes on the
// protocol version it was tested with, and that untested ones are left
// out.
func TestSessionFeatureProperties(t *testing.T) {
	yes, no := true, false
	f := &tlsreport.SessionFeatures{
		TestedWith:           "TLS 1.2",
		ExtendedMasterSecret: &yes,
		SecureRenegotiation:  &yes,
		Compression:          "none",
		SessionTickets:       &no,
		OCSPStapling:         &yes,
		OCSPTestedWith:       "TLS 1.3",
	}
	got := sessionFeatureProperties(f, "TLS 1.2")
	want := []Property{
		{"clavesight:extended-master-secret", "yes"},
		{"clavesight:secure-renegotiation", "yes"},
		{"clavesight:compression", "none"},
		{"clavesight:session-tickets", "no"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("TLS 1.2: got %v, want %v", got, want)
	}
	if got := sessionFeatureProperties(f, "TLS 1.3"); !reflect.DeepEqual(got, []Property{{"clavesight:ocsp-stapling", "yes"}}) {
		t.Errorf("TLS 1.3: got %v", got)
	}
	if got := sessionFeatureProperties(nil, "TLS 1.2"); len(got) != 0 {
		t.Errorf("no features: got %v", got)
	}

	// A server with CBC suites was asked about encrypt-then-MAC too, and a
	// question it was not asked has no answer.
	if got := sessionFeatureProperties(&tlsreport.SessionFeatures{TestedWith: "TLS 1.1", EncryptThenMAC: &no}, "TLS 1.1"); !reflect.DeepEqual(got, []Property{{"clavesight:encrypt-then-mac", "no"}}) {
		t.Errorf("TLS 1.1: got %v", got)
	}
	client := clientSessionFeatureProperties(tlsreport.ClientSessionFeatures{ExtendedMasterSecret: true, Compression: []string{"none"}})
	if client[0] != (Property{"clavesight:extended-master-secret", "offered"}) || client[2] != (Property{"clavesight:encrypt-then-mac", "not offered"}) ||
		client[len(client)-1] != (Property{"clavesight:compression", "offered: none"}) {
		t.Errorf("client: got %v", client)
	}
}
