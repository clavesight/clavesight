// Package hostreport is the report on one machine, made by "clavesight
// host": its libraries, packages, settings, trust stores, certificates,
// keys and the post-quantum readiness summary (Report and the types it
// holds), with the few helpers that name its items the same way everywhere.
//
// The hostscan package fills it in; the policy step, the reports, the CBOM,
// the readiness report and the results file read it, without depending on
// the code that reads the machine.
//
// Its files follow hostscan's: the types read by hostscan's inuse.go are in
// inuse.go here, and so on. A comment such as "(inuse.go)" names the
// hostscan file that fills a field in.
//
// A few values are shared with the readers in host/: the trust store kinds
// and sources, the Java capabilities and the TPM description are defined
// here, and the readers use them, so the report and what fills it cannot
// drift apart.
package hostreport
