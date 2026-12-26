package serviceconf

// How SUSE starts Apache. Its unit runs a script, start_apache2, which takes the names for
// <IfDefine> and the modules from /etc/sysconfig/apache2, and not from Apache's own files.
// SUSE's files have their TLS settings in "<IfDefine SSL>", and SSL is not among the names
// that a new installation has. Read from the script of openSUSE Leap 16.0, 2026-12-26.

import (
	"path"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

const (
	suseApacheOptions = "/etc/sysconfig/apache2"
	suseApacheMain    = "/etc/apache2/httpd.conf"
	// suseApacheInclude is written by the script at each start. It includes the files that
	// APACHE_CONF_INCLUDE_FILES and APACHE_CONF_INCLUDE_DIRS name, after Apache's own.
	suseApacheInclude = "/etc/apache2/sysconfig.d/include.conf"
)

// suseApache works out what the script gives Apache. known is false if that cannot be told.
func suseApache(root string) (given scriptStart, known bool) {
	data, err := rootfs.ReadFile(root, suseApacheOptions, maxFile)
	if err != nil || data == nil {
		return given, false
	}
	values := map[string]string{}
	for _, name := range []string{"APACHE_SERVER_FLAGS", "APACHE_MODULES", "APACHE_EXTENDED_STATUS", "APACHE_HTTPD_CONF"} {
		value, plain := variableIn(string(data), []string{name})
		if !plain {
			return given, false
		}
		values[name] = strings.TrimSpace(value)
	}
	if main := values["APACHE_HTTPD_CONF"]; main != "" && main != suseApacheMain {
		return given, false // the files that are read here are not the ones it uses
	}

	given.names = []string{"SYSCONFIG"}
	for _, flag := range strings.Fields(values["APACHE_SERVER_FLAGS"]) { // "SSL", "-DSSL" or "-D SSL"
		if name := strings.TrimPrefix(flag, "-D"); name != "" {
			given.names = append(given.names, name)
		}
	}
	switch values["APACHE_EXTENDED_STATUS"] {
	case "on":
		given.names = append(given.names, "EXTENDED_STATUS")
	case "lua":
		given.names = append(given.names, "LUA_STATUS")
	}

	given.modules = map[string]defined{}
	for _, module := range strings.Fields(values["APACHE_MODULES"]) {
		module = strings.TrimPrefix(module, "mod_")
		state := maybe // the script passes over a module whose file it does not find
		if !strings.ContainsAny(module, `*?[\/`) &&
			len(rootfs.Glob(root, path.Join("/usr/lib*/apache2*", "mod_"+module+".so"))) > 0 {
			state = yes
		}
		given.modules[module] = state
	}
	given.also = []string{suseApacheInclude}
	return given, true
}
