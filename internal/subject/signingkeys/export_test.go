package signingkeys

// What the external test needs of the package's inside.
var (
	SigningKeysFrom  = signingKeysFrom
	SecureBootFrom   = secureBootFrom
	KernelKeysReport = kernelKeysReport
	HashName         = hashName
)

// PolicyTLS is the subject's copy of the policy's TLS rule name.
const PolicyTLS = policyTLS
