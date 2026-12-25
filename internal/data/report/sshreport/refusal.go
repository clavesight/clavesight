package sshreport

import "strings"

// What OpenSSH sends in place of its banner when it turns a connection away.
//
// It does so while too many connections, from anyone, are waiting to log in
// (MaxStartups). OpenSSH 9.8 and later also counts, for each source address,
// connections that end without a login (PerSourcePenalties), which is what a
// scan's are. Past a limit it first drops connections and then, for a while,
// answers each one like this. The words do not tell the two apart: 9.8 and
// later uses the first line for both, and earlier versions the second.
const (
	RefusalGreeting    = "Not allowed at this time"
	oldRefusalGreeting = "Exceeded MaxStartups"
)

// RefusedProblem starts the problem that says the server turned the scan away.
const RefusedProblem = "the server refused the connection"

// RefusalAdvice explains a refused or dropped connection, for a message.
const RefusalAdvice = "OpenSSH does this while too many connections are waiting to log in. " +
	"Version 9.8 and later also does it for a while to an address that has connected often without logging in: " +
	"wait a few minutes, then scan again."

// Refused says whether what a server sent in place of a banner is OpenSSH
// turning the connection away.
func Refused(greeting string) bool {
	return strings.HasPrefix(greeting, RefusalGreeting) || strings.HasPrefix(greeting, oldRefusalGreeting)
}
