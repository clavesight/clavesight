package hostreport

// Status values for an SChannel protocol version, cipher suite, group or
// signature scheme.
const (
	StatusEnabled      = "enabled"
	StatusDisabled     = "disabled"
	StatusOnRequest    = "only if an application asks for it"
	StatusNotSupported = "not supported by this Windows"
)
