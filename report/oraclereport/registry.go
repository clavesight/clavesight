package oraclereport

// NNEPrimitives are the building blocks reported for Oracle Net without
// TLS. Connections on such a port are protected by Oracle's Native Network
// Encryption (NNE) or not at all. NNE agrees its keys with a classic,
// unauthenticated Diffie-Hellman exchange whose size cannot be chosen, so
// one primitive covers it; the security policy decides how it is
// classified.
var NNEPrimitives = []string{"Oracle-NNE"}

// AllPrimitives lists every building block this scanner can report. The
// tests use it to check the built-in policy covers them all.
func AllPrimitives() []string {
	return append([]string{}, NNEPrimitives...)
}
