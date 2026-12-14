package pptpreport

// PPTPPrimitives are the building blocks reported for a PPTP server. PPTP
// has no public-key cryptography to list: logins use MS-CHAPv2 and traffic
// is encrypted with MPPE (RC4), and none of it can be chosen or upgraded.
// So one primitive covers it, and the security policy decides how it is
// classified.
var PPTPPrimitives = []string{"PPTP"}

// AllPrimitives lists every building block this scanner can report. The
// tests use it to check the built-in policy covers them all.
func AllPrimitives() []string {
	return append([]string{}, PPTPPrimitives...)
}
