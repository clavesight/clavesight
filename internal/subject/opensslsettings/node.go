package opensslsettings

// Which part of an OpenSSL configuration a Node.js reads. Node.js is built to start
// from a name of its own, nodejs_conf, and then takes no notice of openssl_conf, where
// every other program starts. Red Hat's is built with the usual name. The name is a
// text in the program, or in its library where Node.js is one ("libnode.so.127").
//
// Tried with Node.js's own 24.24.0, Ubuntu's 22.22.1 and AlmaLinux's 24.24.0.

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// sharedOption makes any Node.js start from the usual name.
const sharedOption = "--openssl-shared-config"

// sharedSetting asks for it. It is read from NODE_OPTIONS only.
var sharedSetting = processreport.StartSetting{Name: sharedOption, Variables: []string{processreport.NodeOptionsVariable}, InContainers: true,
	UsedBy: processreport.Program.IsNode,
	Value: func(start processreport.Start) string {
		if slices.Contains(processreport.NodeOptions(start.Variables[processreport.NodeOptionsVariable]), sharedOption) {
			return sharedOption
		}
		return ""
	}}

// eitherConf is for a Node.js that could not be read: both parts of the file count.
const eitherConf = "either"

// nodeReader says where the programs under one root start from.
type nodeReader struct {
	root  string
	known map[string]string // by the file read
}

// readsFrom gives sysconfig.NodeConf, eitherConf, or "" for the usual name.
func (r nodeReader) readsFrom(process processreport.Process) string {
	if !(processreport.Program{Name: process.FileName()}).IsNode() || process.Settings[sharedOption] != "" {
		return ""
	}
	file := process.Program
	for _, loaded := range process.Files {
		if strings.HasPrefix(filepath.Base(loaded), "libnode.") {
			file = loaded
		}
	}
	if _, known := r.known[file]; !known {
		r.known[file] = r.read(file)
	}
	return r.known[file]
}

func (r nodeReader) read(file string) string {
	data, err := rootfs.ReadFile(r.root, file, regularfile.MaxProgram)
	switch {
	case err != nil:
		return eitherConf
	case bytes.Contains(data, []byte("\x00"+sysconfig.NodeConf+"\x00")):
		return sysconfig.NodeConf
	}
	return ""
}
