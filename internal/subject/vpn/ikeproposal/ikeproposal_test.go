package ikeproposal

import (
	"reflect"
	"slices"
	"testing"
)

// TestProposals checks which proposals require, offer or lack ML-KEM, in
// both programs' ways of writing them.
func TestProposals(t *testing.T) {
	cases := []struct {
		software, value  string
		requires, offers bool
		names            []string
	}{
		// strongSwan: an additional round of ML-KEM alone is required...
		{"strongSwan", "aes256gcm16-prfsha384-ecp256-ke1_mlkem768", true, true, []string{"ecp256", "mlkem768"}},
		// ... "ke1_none" makes it optional (seen on the wire with 6.0.6) ...
		{"strongSwan", "aes256gcm16-prfsha384-ecp256-ke1_mlkem768-ke1_none", false, true, []string{"ecp256", "mlkem768"}},
		// ... ML-KEM as one of the first exchange's alternatives is optional ...
		{"strongSwan", "aes256-sha256-x25519-mlkem768", false, true, []string{"x25519", "mlkem768"}},
		// ... ML-KEM alone as the first exchange is required ...
		{"strongSwan", "aes256-sha256-mlkem1024", true, true, []string{"mlkem1024"}},
		// ... and the "default" word adds a proposal without it.
		{"strongSwan", "aes256-sha256-x25519-ke1_mlkem768, default", false, true, []string{"x25519", "mlkem768"}},
		{"strongSwan", "aes256-sha256-modp2048", false, false, []string{"modp2048"}},
		// Libreswan 5.4's ";addke1=" form, required and optional.
		{"Libreswan", "aes_gcm256-sha2_256-dh19;addke1=ml_kem_768", true, true, []string{"dh19", "ml_kem_768"}},
		{"Libreswan", "aes;addke1=ml_kem_768+none", false, true, []string{"ml_kem_768"}},
		{"Libreswan", "aes-sha2-dh19+ml_kem_768", false, true, []string{"dh19", "ml_kem_768"}},
		{"Libreswan", "aes-sha2-ml_kem_768", true, true, []string{"ml_kem_768"}},
		// Red Hat's crypto policy (DEFAULT, crypto-policies 20260811).
		{"Libreswan", "aes_gcm256-sha2_512+sha2_256-dh19+dh14+dh31+dh21+dh20+dh15+dh16+dh18,aes128-sha2_256-dh19+dh14", false, false,
			[]string{"dh19", "dh14", "dh31", "dh21", "dh20", "dh15", "dh16", "dh18"}},
		// The older form with the key exchange after ";".
		{"Libreswan", "aes-sha2;modp2048", false, false, []string{"modp2048"}},
	}
	for _, c := range cases {
		parse := ParseStrongSwan
		if c.software == "Libreswan" {
			parse = ParseLibreswan
		}
		proposals := parse(c.value)
		requires, offers := len(proposals) > 0, false
		for _, p := range proposals {
			requires = requires && p.RequiresMLKEM()
			offers = offers || p.OffersMLKEM()
		}
		if requires != c.requires || offers != c.offers {
			t.Errorf("%s %q: requires %v offers %v, want %v %v", c.software, c.value, requires, offers, c.requires, c.offers)
		}
		if got := AllKeyExchanges(proposals); !reflect.DeepEqual(got, c.names) {
			t.Errorf("%s %q: key exchanges %v, want %v", c.software, c.value, got, c.names)
		}
	}
}

// TestProposalWords: the parts of a proposal that are easy to misread.
func TestProposalWords(t *testing.T) {
	mlkem := func(id int) bool { return IsMLKEM(id) }
	for _, c := range []struct {
		software, value                       string
		count                                 int
		requires, first, prefers, onlyDefault bool // of the first proposal
	}{
		{"strongSwan", " AES256-SHA256-MLKEM768 , ", 1, true, true, true, false},
		{"strongSwan", "default!", 1, false, false, false, true},
		{"strongSwan", "aes256-sha256-x25519-ke2_mlkem768", 1, true, false, true, false},
		{"strongSwan", "aes256-sha256-x25519-ke1_none-ke1_mlkem768", 1, false, false, false, false},
		{"strongSwan", "aes256-sha256", 1, false, false, false, false},
		{"Libreswan", ", AES-SHA2-ML_KEM_768,", 1, true, true, true, false},
		{"Libreswan", "aes-sha2;ke=ml_kem_768", 1, true, true, true, false},
		{"Libreswan", "aes-sha2-dh19;addke0=ml_kem_768;addke8=ml_kem_768;addkeX=ml_kem_768;x=ml_kem_768", 1, false, false, false, false},
		{"Libreswan", "aes-sha2-dh19;addke7=ml_kem_768", 1, true, false, true, false},
		{"Libreswan", "aes-sha2-dh19;sha1", 1, false, false, false, false},
	} {
		got := ParseProposals(c.software, c.value)
		if len(got) != c.count {
			t.Errorf("%s %q: %+v", c.software, c.value, got)
			continue
		}
		p := got[0]
		if p.RequiresMLKEM() != c.requires || p.RequiresMLKEMFirst() != c.first || p.Prefers(mlkem) != c.prefers || p.Default != c.onlyDefault {
			t.Errorf("%s %q: requires %v, first %v, prefers %v: %+v", c.software, c.value, p.RequiresMLKEM(), p.RequiresMLKEMFirst(), p.Prefers(mlkem), p)
		}
	}
	if got := ParseLibreswan("aes-sha2-dh19;sha1")[0].KeyExchange; !slices.Equal(got, []string{"dh19"}) {
		t.Errorf("a word that is no key exchange replaced it: %q", got)
	}
	// strongSwan's own proposal, whatever is said beside it, asks for none.
	if p := (Proposal{Default: true, KeyExchange: []string{"mlkem768"}}); p.RequiresMLKEM() || p.RequiresMLKEMFirst() {
		t.Error("the default proposal requires ML-KEM")
	}
}
