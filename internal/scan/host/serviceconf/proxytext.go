package serviceconf

// Traefik's and Envoy's sites, for WebHosts. Both are configured in YAML (or
// TOML or JSON) that this package has no reader for, and the third-party
// readers for those are not used. What is needed is only a few settings that
// are written the same way wherever they are, so they are found in the text:
//
//   - Traefik: the host names are in the rules of its routers, as
//     Host(`shop.example.com`) or HostSNI(`shop.example.com`), and the ports
//     are the "address" of its entry points (":443").
//   - Envoy: the names are the "server_names" of a filter chain, and the
//     ports are the "port_value"s of its listeners.
//
// Which entry point a router uses, and which names a listener's filter chains
// are for, are not worked out: every name found is given to every port found.
// A name a port does not serve gets the default answer and is left out of the
// report, so the cost is a few more connections. A port that is not TLS
// (Traefik's port 80) is never connected to.
//
// Not read: settings made by Docker labels, Kubernetes resources or a
// control plane, which are not files; and files inside a container, whose
// ports a probe from the host cannot reach unless they are published.

import (
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// maxProxyFile is the most of one configuration file that is read, and
// maxProxyFiles how many of a folder's.
const (
	maxProxyFile  = 1 << 20
	maxProxyFiles = 50
)

// traefikFiles are the static configuration files; the dynamic ones are
// named in them, or are in the folders it is usually kept in.
var traefikFiles = []string{
	"/etc/traefik/traefik.yml", "/etc/traefik/traefik.yaml", "/etc/traefik/traefik.toml",
	"/usr/local/etc/traefik/traefik.yml", "/usr/local/etc/traefik/traefik.yaml", "/usr/local/etc/traefik/traefik.toml",
	"/usr/local/etc/traefik.toml", "/usr/local/etc/traefik.yml", // FreeBSD's package
}

// traefikOwnFolder is the only one of their folders that every Traefik looks in by itself
// (traefikstart.go). Those in the others are used only when --configFile names them.
const traefikOwnFolder = "/etc/traefik"

// traefikFolders are where its dynamic files are usually kept.
var traefikFolders = []string{"/etc/traefik/dynamic", "/etc/traefik/conf.d", "/etc/traefik/config", "/usr/local/etc/traefik/dynamic"}

var (
	traefikRule     = regexp.MustCompile(`Host(?:SNI)?\(([^)]*)\)`)
	quoted          = regexp.MustCompile("[`\"']([^`\"']+)[`\"']")
	traefikAddress  = regexp.MustCompile(`(?m)(?:^|[{,])\s*"?address"?\s*[:=]\s*["']?([^"'\s},]*)["']?`)
	traefikProvider = regexp.MustCompile(`(?m)(?:^|[{,])\s*"?(?:directory|filename)"?\s*[:=]\s*["']?([^"'\s},]+)["']?`)
)

// textFile is a configuration file that was read.
type textFile struct{ path, text string }

// traefikTexts reads Traefik's configuration in its usual places: the static
// files, and the dynamic ones, each once.
func traefikTexts(root string) (static, dynamic []textFile) {
	return traefikTextsIn(root, "", traefikFiles, traefikFolders)
}

// traefikTextsIn does the same for these static files, the dynamic ones they
// name and those in these folders. started is the folder that Traefik was started in, where
// names that are not full start from; "" if it is not known, and those are left out.
func traefikTextsIn(root, started string, files, folders []string) (static, dynamic []textFile) {
	named := []textFile{}
	for _, file := range files {
		if text, ok := proxyFile(root, file); ok {
			static = append(static, textFile{file, text})
			// The dynamic configuration the static file points to.
			for _, match := range traefikProvider.FindAllStringSubmatch(text, -1) {
				name := match[1]
				if !path.IsAbs(name) && started != "" {
					name = path.Join(started, name)
				}
				if path.IsAbs(name) && name != "/" { // "/" is every file there is
					named = append(named, proxyFileOrFolder(root, name)...)
				}
			}
		}
	}
	if len(static) == 0 {
		return nil, nil
	}
	for _, folder := range folders {
		named = append(named, proxyFolder(root, folder)...)
	}
	seen := map[string]bool{}
	for _, file := range static {
		seen[file.path] = true
	}
	for _, file := range named {
		if !seen[file.path] {
			seen[file.path] = true
			dynamic = append(dynamic, file)
		}
	}
	return static, dynamic
}

// traefikSites gives the sites of the Traefik in the usual places, and of those that are
// running. Each is one site: all its names on all its ports.
func traefikSites(root string, named Named) []site {
	static, dynamic := traefikTexts(root)
	sites := traefikSitesIn(append(static, dynamic...))
	for _, start := range named.Traefiks() {
		read := start.Read(root)
		sites = append(sites, traefikSitesIn(append(read.static, read.dynamic...))...)
	}
	return sites
}

// traefikSitesIn gives the site in these files, nil if they have no port.
func traefikSitesIn(files []textFile) []site {
	entry := site{}
	for _, file := range files {
		for _, match := range traefikAddress.FindAllStringSubmatch(file.text, -1) {
			if port := portAfterColon(match[1]); port > 0 {
				entry.ports = appendNew(entry.ports, port)
			}
		}
		for _, rule := range traefikRule.FindAllStringSubmatch(file.text, -1) {
			for _, name := range quoted.FindAllStringSubmatch(rule[1], -1) {
				// In a TOML string the quotes are themselves escaped (\").
				entry.names = append(entry.names, strings.TrimSuffix(name[1], `\`))
			}
		}
	}
	if len(entry.ports) == 0 {
		return nil
	}
	return []site{entry}
}

var (
	envoyPort      = regexp.MustCompile(`"?port_value"?\s*:\s*(\d+)`)
	envoyFlowNames = regexp.MustCompile(`"?server_names"?\s*:\s*\[([^\]]*)\]`)
	envoyBlockHead = regexp.MustCompile(`^(\s*)server_names:\s*$`)
)

// envoySites gives Envoy's one site: all its names on all its ports. nil if
// there is no Envoy configuration.
func envoySites(root string, layout Layout) []site {
	entry, found := site{}, false
	for _, file := range envoyTexts(root, layout) {
		text := file.text
		found = true
		for _, match := range envoyPort.FindAllStringSubmatch(text, -1) {
			if port, err := strconv.Atoi(match[1]); err == nil && port > 0 && port < 65536 {
				entry.ports = appendNew(entry.ports, port)
			}
		}
		for _, match := range envoyFlowNames.FindAllStringSubmatch(text, -1) {
			for _, name := range quoted.FindAllStringSubmatch(match[1], -1) {
				entry.names = append(entry.names, name[1])
			}
			// An unquoted flow list: [a.example.com, b.example.com]
			if !quoted.MatchString(match[1]) {
				for _, name := range strings.Split(match[1], ",") {
					entry.names = append(entry.names, strings.TrimSpace(name))
				}
			}
		}
		entry.names = append(entry.names, envoyBlockNames(text)...)
	}
	if !found || len(entry.ports) == 0 {
		return nil
	}
	return []site{entry}
}

// envoyBlockNames reads server_names written as a YAML list on the lines
// after it:
//
//	server_names:
//	  - shop.example.com
//	  - "blog.example.com"
func envoyBlockNames(text string) []string {
	names, indent, inList := []string{}, "", false
	for _, line := range strings.Split(text, "\n") {
		if head := envoyBlockHead.FindStringSubmatch(line); head != nil {
			indent, inList = head[1], true
			continue
		}
		if !inList {
			continue
		}
		trimmed := strings.TrimSpace(line)
		item, isItem := strings.CutPrefix(trimmed, "- ")
		if !isItem || len(line)-len(strings.TrimLeft(line, " \t")) < len(indent) {
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				inList = false // the list is over
			}
			continue
		}
		names = append(names, strings.Trim(strings.TrimSpace(withoutComment(item)), `"'`))
	}
	return names
}

// proxyFile reads one file inside root.
func proxyFile(root, file string) (string, bool) {
	data, err := rootfs.ReadFile(root, file, maxProxyFile)
	if err != nil || data == nil {
		return "", false
	}
	return string(data), true
}

// maxProxyDepth is how many folders deep a folder of files is read.
const maxProxyDepth = 4

// proxyFolder reads the YAML, TOML and JSON files of a folder, and of the
// folders in it, as Traefik does. nil if it is not a folder.
//
// Kubernetes keeps what it mounts in a folder with a date for its name, and links
// to it ("tls.yml" to "..data/tls.yml", and "..data" to "..2026_12_24_..."), so a
// file is met twice. It is given once, by the name its owner gave it.
func proxyFolder(root, folder string) []textFile {
	if _, err := rootfs.ReadDir(root, folder); err != nil {
		return nil
	}
	texts := addProxyFolder([]textFile{}, root, folder, maxProxyDepth)
	// The files in the dated folders go last, so that the links win.
	slices.SortStableFunc(texts, func(a, b textFile) int { return dated(a.path) - dated(b.path) })
	once, seen := []textFile{}, []os.FileInfo{}
	for _, text := range texts {
		info, err := os.Stat(rootfs.Locate(root, text.path))
		if err == nil {
			if slices.ContainsFunc(seen, func(other os.FileInfo) bool { return os.SameFile(info, other) }) {
				continue
			}
			seen = append(seen, info)
		}
		once = append(once, text)
	}
	return once
}

// dated is 1 for a file in one of Kubernetes' own folders, whose names start with
// two dots, and 0 for any other.
func dated(file string) int {
	if strings.Contains(file, "/..") {
		return 1
	}
	return 0
}

// addProxyFolder adds a folder's files to those found, down to a depth.
func addProxyFolder(texts []textFile, root, folder string, depth int) []textFile {
	entries, err := rootfs.ReadDir(root, folder)
	if err != nil || depth == 0 {
		return texts
	}
	for _, entry := range entries {
		name := path.Join(folder, entry.Name())
		if entry.IsDir() {
			texts = addProxyFolder(texts, root, name, depth-1)
			continue
		}
		switch strings.ToLower(path.Ext(entry.Name())) {
		case ".yml", ".yaml", ".toml", ".json":
			if len(texts) >= maxProxyFiles {
				return texts
			}
			if text, ok := proxyFile(root, name); ok {
				texts = append(texts, textFile{name, text})
			}
		}
	}
	return texts
}

// proxyFileOrFolder reads what a provider names, a file or a folder of them.
func proxyFileOrFolder(root, name string) []textFile {
	if texts := proxyFolder(root, name); texts != nil {
		return texts
	}
	if text, ok := proxyFile(root, name); ok {
		return []textFile{{name, text}}
	}
	return nil
}

// portAfterColon gives the port of an address such as ":443" or "0.0.0.0:8443"
// ("" and "443/udp" have none).
func portAfterColon(address string) int {
	address, _, _ = strings.Cut(address, "/")
	port, err := strconv.Atoi(address[strings.LastIndex(address, ":")+1:])
	if err != nil || !strings.Contains(address, ":") || port <= 0 || port > 65535 {
		return 0
	}
	return port
}

// appendNew adds a port to a list unless it is already there.
func appendNew(ports []int, port int) []int {
	for _, existing := range ports {
		if existing == port {
			return ports
		}
	}
	return append(ports, port)
}
