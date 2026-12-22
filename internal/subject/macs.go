package subject

// SSH and IKE choose the cipher and the MAC separately, so whether a mode
// that does not check integrity itself (CBC, CTR) is safe depends on every
// MAC that could be chosen with it. The policy has a use for each answer.

import "github.com/clavesight/clavesight/internal/data/report/judgement"

// CipherUse gives the use to judge ciphers under, from the verdicts on the
// MACs that can be chosen with them: UseWeakMAC if any is non-compliant,
// UseStrongMAC if all pass, and "" (the general rules) if that is not
// known, because there are none or one is not covered by the policy.
func CipherUse(macs []judgement.Verdict) string {
	use := UseStrongMAC
	if len(macs) == 0 {
		use = ""
	}
	for _, mac := range macs {
		switch mac.Classification {
		case judgement.NonCompliant:
			return UseWeakMAC
		case judgement.Compliant, judgement.NotPreferred:
		default:
			use = ""
		}
	}
	return use
}
