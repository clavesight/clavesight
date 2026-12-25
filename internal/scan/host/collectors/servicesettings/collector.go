// Package servicesettings reads the TLS settings of the services installed on a Linux or
// FreeBSD machine, and of those that run in containers, as they are written. It reads
// stopped services too. What a setting means is worked out from the report, by package
// subject/
//
// Each program has a file of its own, which says which settings are kept and where they
// count. It is listed in readers below; its rules are a file of the same name in the
// subject.
package servicesettings

import (
	"runtime"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject"
)

// Collector reads the services' settings. It holds nothing.
type Collector struct{}

var (
	_ subject.Collecting = Collector{}
	_ subject.Started    = Collector{}
)

// readers list each program's settings under root, if it is installed, in the report's
// order.
var readers = []func(root string) []servicereport.Setting{
	readNginx,
	readApache,
	readPostgreSQL,
	readMySQL,
	readPostfix,
	readDovecot,
	readHAProxy,
	readExim,
	readProFTPD,
	readVsftpd,
	readOpenLDAP,
	readOpenVPN,
	readStunnel,
	readLighttpd,
	readSquid,
	func(root string) []servicereport.Setting { return readRedis(root, serviceconf.Redis) },
	func(root string) []servicereport.Setting { return readRedis(root, serviceconf.Valkey) },
	readCoturn,
	readCaddy,
	readTraefik,
	readEnvoy,
	readMongoDB,
	readRabbitMQ,
	readProsody,
	readEjabberd,
	readSamba,
	readCUPS,
}

// Collect reads the settings. Windows' services use SChannel, whose settings
// are read by their own collector.
func (Collector) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	if runtime.GOOS != "windows" {
		report.ServiceSettings = read(root)
	}
}

// read lists the TLS settings of the installed services under root.
func read(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	for _, list := range readers {
		found = append(found, list(root)...)
	}
	for i := range found {
		if found[i].CipherLists == nil {
			found[i].CipherLists = []string{}
		}
		if found[i].Ports == nil {
			found[i].Ports = []int{} // an empty list in the JSON
		}
	}
	return found
}
