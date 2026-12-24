package serviceconf

// MongoDB's settings file, which is YAML. The TLS settings are under "net.tls", or
// "net.ssl" before 4.2. A key can also be written with its dots ("net.tls.mode: x").

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// MongoDB is where its files are: those of the server, and of the router in front of
// several servers. They are not read as lines, but by MongoDBConfigs.
var MongoDB = Layout{Name: servicereport.MongoDB, Programs: []string{"mongod", "mongos"}}

// mongoFiles are the packages' files, on Linux and on FreeBSD.
var mongoFiles = []string{"/etc/mongod.conf", "/etc/mongos.conf", "/usr/local/etc/mongodb.conf"}

// MongoSetting is one setting, by its full name in lower case ("net.tls.mode").
type MongoSetting struct {
	Name, Value string
	Line        int
}

// MongoConfig is the settings of one file.
type MongoConfig struct {
	Path     string
	Settings map[string]MongoSetting
}

// Get gives a setting of "net.tls", by that name or its older one.
func (c MongoConfig) Get(name, older string) (MongoSetting, bool) {
	s, set := c.Settings["net.tls."+strings.ToLower(name)]
	if !set {
		s, set = c.Settings["net.ssl."+strings.ToLower(older)]
	}
	return s, set
}

// UsesTLS says whether TLS is switched on; it is off unless a mode is given.
func (c MongoConfig) UsesTLS() bool {
	mode, set := c.Get("mode", "mode")
	return set && mode.Value != "" && !strings.EqualFold(mode.Value, "disabled")
}

// MongoDBConfigs reads the files that are there.
func MongoDBConfigs(root string) []MongoConfig {
	found := []MongoConfig{}
	for _, file := range mongoFiles {
		text, ok := proxyFile(root, file)
		if !ok {
			continue
		}
		config := MongoConfig{Path: file, Settings: map[string]MongoSetting{}}
		for _, s := range yamlSettings(text) {
			if s.unread {
				continue // an alias, or the like
			}
			name := strings.Join(s.keys, ".")
			config.Settings[strings.ToLower(name)] = MongoSetting{Name: name, Value: strings.Join(s.values, ","), Line: s.line}
		}
		found = append(found, config)
	}
	return found
}

// MongoDBCertificates gives the certificates they name. The key is in the same file.
func MongoDBCertificates(root string) []NamedCertificate {
	found := []NamedCertificate{}
	for _, config := range MongoDBConfigs(root) {
		if !config.UsesTLS() {
			continue
		}
		for _, name := range [][2]string{{"certificateKeyFile", "PEMKeyFile"}, {"clusterFile", "clusterFile"}} {
			if s, set := config.Get(name[0], name[1]); set && strings.HasPrefix(s.Value, "/") {
				found = append(found, NamedCertificate{Config: config.Path, Certificate: s.Value})
			}
		}
	}
	return found
}
