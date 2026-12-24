// Package vncreport is what a VNC scan found (Report), and the table of VNC
// security types (registry.go): their numbers, names and building blocks.
// The scanner (scan/protocols/vnc) fills the report in; the policy, the reports and the
// CBOM read it, without depending on the scanner.
package vncreport
