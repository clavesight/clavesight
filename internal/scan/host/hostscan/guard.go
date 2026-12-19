package hostscan

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/util/crash"
)

// faultsListed is the most files the disk search names as stopping it with a
// fault; the rest are only counted, so that many of them cannot fill the
// report.
const faultsListed = 10

// guard runs one step of the scan. A fault in it (a panic, on something
// nobody foresaw) becomes a problem in the report, and the scan goes on.
// Without this, one file would end the scan with no report, and a user or a
// container could plant one to keep the machine from being scanned.
//
// It is used around each file of the disk search and around each later step
// that reads the machine. ok is false if the step stopped.
func guard(report *hostreport.Report, what string, step func()) (ok bool) {
	if err := crash.Catch(step); err != nil {
		report.Problems = append(report.Problems, what+": "+err.Error())
		return false
	}
	return true
}
