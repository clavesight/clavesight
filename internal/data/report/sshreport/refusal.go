package sshreport

// OpenSSH 9.8 and later counts, for each source address, connections that
// end without a login (PerSourcePenalties), which is what a scan's are.
// Past a limit it first drops connections and then, for a while, answers
// each one with this line in place of its banner.
const RefusalGreeting = "Not allowed at this time"

// RefusalAdvice explains a refused or dropped connection, for a message.
const RefusalAdvice = "OpenSSH 9.8 and later does this for a while to an address that has connected often without logging in: wait a few minutes, then scan again."
