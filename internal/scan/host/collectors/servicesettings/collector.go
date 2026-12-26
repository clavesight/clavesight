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
	usual(serviceconf.Nginx, readNginx),
	usual(serviceconf.Apache, readApache),
	usual(serviceconf.PostgreSQL, readPostgreSQL),
	usual(serviceconf.MariaDB, readMySQL),
	readPostfix,
	readDovecot,
	usual(serviceconf.HAProxy, readHAProxy),
	usual(serviceconf.Exim, readExim),
	readProFTPD,
	readVsftpd,
	readOpenLDAP,
	readOpenVPN,
	usual(serviceconf.Stunnel, readStunnel),
	readLighttpd,
	readSquid,
	usual(serviceconf.Redis, readRedis),
	usual(serviceconf.Valkey, readRedis),
	readCoturn,
	usual(serviceconf.Caddy, readCaddy),
	readTraefik,
	usual(serviceconf.Envoy, readEnvoy),
	readMongoDB,
	readRabbitMQ,
	readProsody,
	readEjabberd,
	readSamba,
	readCUPS,
}

// nameable are the programs that can be told of their settings files when they are started,
// or be given settings then, in the report's order: those of serviceconf/named.go and given.go, but for Mosquitto, of which only the
// certificates are read, and OpenSSH, which has a collector of its own.
var nameable = []struct {
	layout serviceconf.Layout
	read   func(root string, layout serviceconf.Layout) []servicereport.Setting
}{
	{serviceconf.Nginx, readNginx},
	{serviceconf.Apache, readApache},
	{serviceconf.PostgreSQL, readPostgreSQL},
	{serviceconf.MariaDB, readMySQL},
	{serviceconf.HAProxy, readHAProxy},
	{serviceconf.Exim, readExim},
	{serviceconf.Stunnel, readStunnel},
	{serviceconf.Redis, readRedis},
	{serviceconf.Valkey, readRedis},
	{serviceconf.Caddy, readCaddy},
	{serviceconf.Envoy, readEnvoy},
}

// usual reads one of them from its usual places.
func usual(layout serviceconf.Layout, read func(string, serviceconf.Layout) []servicereport.Setting) func(root string) []servicereport.Setting {
	return func(root string) []servicereport.Setting { return read(root, layout) }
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
	return withLists(found)
}

// withLists makes each missing list an empty one, as the JSON has it.
func withLists(found []servicereport.Setting) []servicereport.Setting {
	for i := range found {
		if found[i].CipherLists == nil {
			found[i].CipherLists = []string{}
		}
		if found[i].Ports == nil {
			found[i].Ports = []int{}
		}
	}
	return found
}
