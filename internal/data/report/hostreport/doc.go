// Package hostreport is the report on one machine, made by "clavesight
// host". It puts together what each topic has to say, holds what belongs to
// no topic (the machine itself, what was running, what was searched), and
// the answers about post-quantum cryptography worked out from it all.
//
// Each topic of the report has a package of its own beside this one, with
// its types, the names of the parts the policy judges, and how its items are
// named in the findings (javareport, vpnreport ...). A topic's package never
// imports this one. To add a topic, write its package and give Report a
// field for it.
//
// The hostscan package and its subjects fill the report in; the policy, the
// reports, the CBOM and the results file read it, without depending on the
// code that reads the machine. A few values are shared with that code (the
// trust store kinds and sources, the TPM's description): they are defined
// here, so that the report and what fills it cannot drift apart.
package hostreport
