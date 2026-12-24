package ikeproposal

import (
	"testing"
)

// FuzzProposals checks the reading of a proposal list, in strongSwan's and
// Libreswan's forms.
func FuzzProposals(f *testing.F) {
	f.Add("aes256-sha256-x25519-ke1_mlkem768, aes128gcm16-prfsha256-ecp256")
	f.Add("aes256-sha2;dh19+mlkem768")
	f.Fuzz(func(t *testing.T, value string) {
		for _, proposal := range append(ParseStrongSwan(value), ParseLibreswan(value)...) {
			proposal.RequiresMLKEM()
			proposal.RequiresMLKEMFirst()
			proposal.OffersMLKEM()
		}
	})
}
