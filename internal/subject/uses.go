package subject

// The uses a subject classifies something as, where the policy has
// different rules for each (see ClassAs in Classifier). The policy's own
// names for them are these; its documentation says what each means.
const (
	UseKeyExchange              = "key-exchange"
	UseEndEntity                = "end-entity"
	UseCertificateAuthorityRoot = "certificate-authority-root"
)
