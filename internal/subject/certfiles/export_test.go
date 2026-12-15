package certfiles

// What the external tests need of the package's inside.
var (
	CollectCertificateFiles = collectCertificateFiles
	AddStoreCertificates    = addStoreCertificates
	FileOwner               = fileOwner
)

const (
	LeftTests    = leftTests
	LeftPackages = leftPackages
	LeftBundles  = leftBundles
	LeftTrusted  = leftTrusted
	LeftMachine  = leftMachine
	LeftRefused  = leftRefused

	PolicyTLS = policyTLS
	PolicySSH = policySSH
)
