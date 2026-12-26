// Package kerberos reads the encryption types that Kerberos's own settings allow into the
// report, for the subject of the same name. Package kerberosconf reads the files.
package kerberos

import (
	"slices"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/kerberosreport"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/kerberosconf"
	"github.com/clavesight/clavesight/internal/scan/host/policyfiles"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/subject"
)

// Collector reads Kerberos's settings. It holds nothing.
type Collector struct{}

var _ subject.Collecting = Collector{}

// Collect puts each setting that names encryption types in the report, the machine's own and
// those of its images and containers. The list that a
// crypto policy gives is reported with the policy.
func (Collector) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	add(report, kerberosconf.Read(root), "")
	running := []string{}
	if rootfs.OwnMachine(root) {
		for _, container := range containers.FindRunning() {
			add(report, kerberosconf.Read(container.Root), container.Name)
			running = append(running, container.Name)
		}
	}
	for _, image := range containers.Read(root).Images {
		if !image.Container {
			add(report, kerberosconf.ReadFrom(image.View(root)), image.Name)
			continue
		}
		// A container that is not running, if it has files of its own for this. Those of its
		// image are reported with the image.
		if slices.Contains(running, image.ContainerName()) {
			continue
		}
		view := image.View(root)
		values := slices.DeleteFunc(kerberosconf.ReadFrom(view), func(value kerberosconf.Value) bool {
			_, place := view.Leads(value.File)
			top := containerpaths.Top(containers.OnMachine(root, place))
			return top != "" && !slices.Contains(image.Layers, top)
		})
		add(report, values, image.ContainerName())
	}
}

// add puts these settings in the report. container names the image or container they are in,
// "" for the machine's own.
func add(report *hostreport.Report, values []kerberosconf.Value, container string) {
	for _, value := range values {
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
		setting := kerberosreport.Setting{Name: value.Name, File: value.File, Realm: value.Realm, Server: value.Server, Container: container, Types: []settingreport.Algorithm{}}
		for _, name := range names {
			usual, primitives := kerberosreport.Type(name)
			setting.Types = append(setting.Types, settingreport.Algorithm{Name: usual, Primitives: primitives})
		}
		report.Kerberos = append(report.Kerberos, setting)
	}
}
