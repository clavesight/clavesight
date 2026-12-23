package servicesettings

// stunnel, which puts TLS around the connections of other programs. It has a
// list of key exchange groups of its own, used where "curves" is not set and
// whatever the library or the machine's crypto policy allows. Older releases
// have no ML-KEM in it: on AlmaLinux 10 (OpenSSL 3.5, a policy with ML-KEM)
// stunnel 5.72 refuses ML-KEM until it is told otherwise. 5.82 has it. The
// list is a text in the program, so it is read from there and not worked out
// from the version.
//
// Tried with 5.72 (AlmaLinux 10) and 5.82 (FreeBSD 15.1):
//
//   - "curves", and the default, decide for a client too ("client = yes"),
//     though the manual says for servers only.
//   - "options = NO_TLSv1_3" and "config = MaxProtocol:TLSv1.2" switch TLS 1.3
//     off as "sslVersionMax" does. "config = Groups:..." changes nothing, as
//     the curves are set after it.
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
)

var stunnel = service{
	names:       []string{serviceconf.Stunnel.Name},
	read:        readStunnel,
	restriction: stunnelRestriction,
	versions: func(s servicereport.Setting) []string {
		switch s.Name {
		case "sslversion", "sslversionmin":
			return []string{s.Value}
		case "options":
			// "-NO_SSLv3" takes away the switch that keeps it off.
			if name, on := strings.CutPrefix(s.Value, "-NO_"); on {
				return []string{strings.ReplaceAll(name, "_", ".")}
			}
		}
		return nil
	},
}

// stunnelRestriction says what a setting rules out.
func stunnelRestriction(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
	value := strings.ToLower(s.Value)
	switch s.Name {
	case "curves", "curve":
		why, fix = groupList(s.Value)
		if why != "" && s.Default {
			fix = "set `curves = X25519MLKEM768:X25519:P-256` (in FIPS mode, `SecP256r1MLKEM768:P-256`) " + needsNewSSL
		}
		return why, fix
	case "sslversion":
		// One version alone, or "all".
		if slices.Contains(belowTLS13, value) {
			return noTLS13, "set it to `all`, or remove the line"
		}
	case "sslversionmax":
		if slices.Contains(belowTLS13, value) {
			return noTLS13, "set it to `all`, or remove the line"
		}
	case "options":
		if value == "no_tlsv1_3" {
			return noTLS13, "remove the line"
		}
	case "config":
		if version, is := strings.CutPrefix(value, "maxprotocol:"); is && slices.Contains(belowTLS13, version) {
			return noTLS13, "remove the line"
		}
	}
	return "", ""
}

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
	if isOn(client) {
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
