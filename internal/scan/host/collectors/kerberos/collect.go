// Package kerberos reads the encryption types that Kerberos's own settings allow into the
// report, for the subject of the same name. Package kerberosconf reads the files.
package kerberos

import (
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/kerberosreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/scan/host/kerberosconf"
	"github.com/clavesight/clavesight/internal/scan/host/policyfiles"
	"github.com/clavesight/clavesight/internal/subject"
)

// Collector reads Kerberos's settings. It holds nothing.
type Collector struct{}

var _ subject.Collecting = Collector{}

// Collect puts each setting that names encryption types in the report. The list that a
// crypto policy gives is reported with the policy.
func (Collector) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	for _, value := range kerberosconf.Read(root) {
		if value.File == policyfiles.KerberosLink {
			continue
		}
		names := kerberosreport.Listed(value.Text)
		if value.Realm != "" {
			names = kerberosreport.KeyTypes(value.Text)
		}
		if len(names) == 0 {
			continue // Kerberos takes it for not set, or refuses to work
		}
		setting := kerberosreport.Setting{Name: value.Name, File: value.File, Realm: value.Realm, Types: []settingreport.Algorithm{}}
		for _, name := range names {
			usual, primitives := kerberosreport.Type(name)
			setting.Types = append(setting.Types, settingreport.Algorithm{Name: usual, Primitives: primitives})
		}
		report.Kerberos = append(report.Kerberos, setting)
	}
}
