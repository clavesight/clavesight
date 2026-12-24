package servicesettings

// stunnel. Its own list of key exchange groups is a text in the program, so it is read
// from there and not worked out from the version.
//
// The file is in parts: settings before the first "[name]" are for every
// service, and those after it for that one.

import (
	"regexp"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

// stunnelKept says whether a line is one of the settings kept. Of "options"
// and "config", which can set many things, only those about versions are.
func stunnelKept(s servicereport.Setting) bool {
	value := strings.ToLower(s.Value)
	switch s.Name {
	case "curves", "curve", "sslversion", "sslversionmax", "sslversionmin", "ciphers", "ciphersuites":
		return true
	case "options":
		return strings.Contains(value, "no_tlsv1") || strings.Contains(value, "no_sslv")
	case "config":
		return strings.HasPrefix(value, "maxprotocol:")
	}
	return false
}

// stunnelPart is the settings of one service, or those for every service.
type stunnelPart struct {
	kept   []servicereport.Setting
	values map[string]string // every setting, the last of each name
}

// hasCurves says whether the part sets the curves.
func (p *stunnelPart) hasCurves() bool {
	return slices.ContainsFunc(p.kept, func(s servicereport.Setting) bool { return s.Name == "curves" || s.Name == "curve" })
}

// readStunnel gives the TLS settings of each of stunnel's configurations.
func readStunnel(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.Stunnel
	programs := programFiles(root, layout.Programs)
	if len(programs) == 0 {
		return found
	}
	defaults := stunnelDefault(root, programs)
	for _, config := range layout.Open(root) {
		found = append(found, readStunnelConfig(config, layout, defaults)...)
	}
	return found
}

// readStunnelConfig reads one configuration. defaults is the program's own
// list of curves, "" if it is not known.
func readStunnelConfig(config *serviceconf.Config, layout serviceconf.Layout, defaults string) []servicereport.Setting {
	every := &stunnelPart{values: map[string]string{}} // the settings for every service
	services, byBlock := []*stunnelPart{}, map[int]*stunnelPart{}
	for _, line := range config.InOrder() {
		if strings.HasPrefix(line.Word, "[") || strings.HasPrefix(line.Word, ";") {
			continue // the start of a part, or a comment
		}
		part := every
		if line.Block != nil {
			if part = byBlock[line.Block.ID]; part == nil {
				part = &stunnelPart{values: map[string]string{}}
				byBlock[line.Block.ID] = part
				services = append(services, part)
			}
		}
		s := settingOf(line)
		s.Service, s.Programs = layout.Name, layout.Programs
		part.values[s.Name] = s.Value
		if stunnelKept(s) {
			part.kept = append(part.kept, s)
		}
	}
	if len(services) == 0 {
		if len(every.values) == 0 {
			return nil // an empty file
		}
		// No "[name]": started for one connection by another program (inetd).
		services = []*stunnelPart{{values: map[string]string{}}}
	}

	found, allLocal := []servicereport.Setting{}, true
	usesDefault, defaultLocal := false, true
	for _, service := range services {
		local := stunnelLocal(service, every)
		allLocal = allLocal && local
		for _, s := range service.kept {
			s.LocalOnly = local
			found = append(found, s)
		}
		if !service.hasCurves() && !every.hasCurves() {
			usesDefault, defaultLocal = true, defaultLocal && local
		}
	}
	for i := range every.kept {
		every.kept[i].LocalOnly = allLocal
	}
	found = append(every.kept, found...)
	if usesDefault && defaults != "" {
		found = append(found, servicereport.Setting{Service: layout.Name, Programs: layout.Programs, File: config.Main,
			Name: "curves", Value: defaults, Default: true, LocalOnly: defaultLocal})
	}
	return found
}

// stunnelLocal says whether a service's TLS stays on this machine. A server
// has TLS where it accepts, and a client where it connects to.
func stunnelLocal(service, every *stunnelPart) bool {
	client, set := service.values["client"]
	if !set {
		client = every.values["client"]
	}
	side := "accept"
	if servicesettings.IsOn(client) {
		side = "connect"
	}
	address := service.values[side]
	if strings.HasPrefix(address, "/") {
		return true // a Unix socket
	}
	colon := strings.LastIndex(address, ":")
	if colon < 0 {
		// A port alone: "accept" is then on every address, and "connect" goes
		// to this machine. Nothing at all is a connection handed over.
		return side == "connect" && address != ""
	}
	return localOnly(strings.Trim(address[:colon], "[]")) && colon > 0
}

// maxStunnel is the largest program file read (5.72 is under 300 KB).
const maxStunnel = 16 << 20

// stunnelCurves finds the program's own list: a text on its own that has the
// curves every release so far has had.
var stunnelCurves = regexp.MustCompile(`\x00([A-Za-z0-9:_-]*X25519:P-256:X448[A-Za-z0-9:_-]*)\x00`)

// stunnelDefault is the list of curves built into the program, "" if it cannot
// be read, or if there are two programs that differ.
func stunnelDefault(root string, programs []string) string {
	list := ""
	for _, program := range programs {
		data, err := rootfs.ReadFile(root, program, maxStunnel)
		if err != nil {
			continue
		}
		match := stunnelCurves.FindSubmatch(data)
		if match == nil {
			continue
		}
		if list != "" && list != string(match[1]) {
			return ""
		}
		list = string(match[1])
	}
	return list
}
