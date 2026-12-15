package hostscan

// This file collects Windows' own cryptography files and CNG's algorithms
// (package wincrypto). On other systems the reader returns nothing and the
// report has no such part. (SChannel, Windows' TLS, is a subject of its own:
// package subject/schannel.)

import (
	"runtime"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/wincrypto"
)

// collectWindows adds Windows' cryptography to the report.
func collectWindows(report *hostreport.Report) {
	if runtime.GOOS != "windows" {
		return
	}
	files, problems := wincrypto.SystemFiles()
	report.Problems = append(report.Problems, problems...)
	windowsCrypto := &hostreport.WindowsCrypto{SystemFiles: []hostreport.WindowsFile{}, CNGAlgorithms: []hostreport.CNGAlgorithm{}, Capabilities: []string{}}
	for _, f := range files {
		windowsCrypto.SystemFiles = append(windowsCrypto.SystemFiles, hostreport.WindowsFile{
			Name: f.Name, Path: f.Path, Version: f.Version, Description: f.Description, Role: f.Role})
	}
	algorithms, err := wincrypto.Algorithms()
	if err != nil {
		report.Problems = append(report.Problems, "could not list CNG's algorithms: "+err.Error())
	}
	for _, a := range algorithms {
		windowsCrypto.CNGAlgorithms = append(windowsCrypto.CNGAlgorithms, hostreport.CNGAlgorithm{Name: a.Name, Kind: a.Kind})
	}
	windowsCrypto.Capabilities = wincrypto.Capabilities(algorithms)
	report.WindowsCrypto = windowsCrypto
}
