package subject

// The uses a subject classifies something as, where the policy has
// different rules for each (see ClassAs in Classifier). The policy's own
// names for them are these; its documentation says what each means.
const (
	UseKeyExchange                      = "key-exchange"
	UseEndEntity                        = "end-entity"
	UseCertificateAuthority             = "certificate-authority"
	UseCertificateAuthorityRoot         = "certificate-authority-root"
	UseCertificateAuthorityIntermediate = "certificate-authority-intermediate"
	UseHybridClassical                  = "hybrid-classical"
	UseSoftwareSigning                  = "software-signing"
	// UseStrongMAC and UseWeakMAC: an SSH or IKE cipher whose MAC is
	// chosen separately (see CipherUse).
	UseStrongMAC = "strong-mac"
	UseWeakMAC   = "weak-mac"
)

// KeyExchangeUse gives the use for the classical key exchange of an IKE
// proposal or server. If a post-quantum exchange must go with it (RFC 9370)
// the two together are a hybrid, so the classical one is judged as the
// classical half of a hybrid (see UseHybridClassical). If the post-quantum
// one is optional, the classical one can be used alone and is judged so.
func KeyExchangeUse(requiresPostQuantum bool) string {
	if requiresPostQuantum {
		return UseHybridClassical
	}
	return UseKeyExchange
}
