package serviceconf

// Settings files that a service was told of when it was started, which can be anywhere:
//
//	nginx -c FILE
//	haproxy -f FILE-OR-FOLDER, more than once, or haproxy -- FILE FILE
//	envoy -c FILE, or --config-path FILE
//	caddy run --config FILE, or -c FILE
//	redis-server FILE, and valkey-server FILE
//
// Only the names of these files are taken from a command line, which can hold passwords.
// Settings given there themselves (nginx's -g, Envoy's --config-yaml, Redis's options) are
// not kept.
//
// How each program reads its options was tried 2026-12-26 with nginx 1.31, HAProxy 3.5,
// Envoy 1.36, Caddy 2.11, Redis 8 and Valkey 9:
//
//   - nginx writes its command line anew, as one text ("nginx: master process nginx -c
//     /srv/n.conf"), so a name with a space in it is not found. It takes a name that is not
//     full from a folder it was built with, which is not known: such a name is left out;
//   - HAProxy reads all it is given as one configuration, and of a folder the files that
//     end in ".cfg", by name, without those that start with a dot;
//   - Envoy takes no "=" and refuses the option twice. Caddy uses the last one;
//   - Redis and Valkey put their address where their command line was, so the file is seen
//     only if they are told not to ("set-proc-title no").

import (
	"encoding/json"
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// namedOption is how one service is told of its settings files.
type namedOption struct {
	service string
	program string // its file's name
	setting string // what the names are kept under in Process.Settings
	// files takes the names from the arguments, as written.
	files func(arguments []string) []string
	// fullOnly says that a name that is not full does not start from the folder the
	// program was started in.
	fullOnly bool
}

var namedOptions = []namedOption{
	{service: Nginx.Name, program: "nginx", setting: "nginx -c", files: nginxNamed, fullOnly: true},
	{service: HAProxy.Name, program: "haproxy", setting: "haproxy -f", files: haproxyNamed},
	{service: Envoy.Name, program: "envoy", setting: "envoy -c", files: envoyNamed},
	{service: Caddy.Name, program: "caddy", setting: "caddy --config", files: caddyNamed},
	{service: Redis.Name, program: "redis-server", setting: "redis-server FILE", files: redisNamed},
	{service: Valkey.Name, program: "valkey-server", setting: "valkey-server FILE", files: redisNamed},
}

// NamedSettings asks for the names of the files, of the services above.
func NamedSettings() []processreport.StartSetting {
	settings := []processreport.StartSetting{}
	for _, option := range namedOptions {
		settings = append(settings, processreport.StartSetting{Name: option.setting, Arguments: true, InContainers: true,
			UsedBy: func(program processreport.Program) bool { return program.Name == option.program },
			Value:  option.value})
	}
	return settings
}

// value gives the names in full, as a JSON list, "" for none.
func (o namedOption) value(start processreport.Start) string {
	full := []string{}
	for _, name := range o.files(start.Arguments) {
		if name == "" || name == "-" { // "-" is what is typed in
			continue
		}
		if !o.fullOnly {
			name = start.FullName(name)
		}
		if path.IsAbs(name) {
			full = append(full, path.Clean(name))
		}
	}
	if len(full) == 0 {
		return ""
	}
	text, err := json.Marshal(full)
	if err != nil {
		return ""
	}
	return string(text)
}

// nginxNamed reads nginx's options. One letter can follow another ("-tc FILE"), and a value
// can follow its letter at once.
func nginxNamed(arguments []string) []string {
	// The same text whether the system gives it whole (Linux) or split (FreeBSD).
	if rewritten, is := strings.CutPrefix(strings.Join(arguments, " "), "nginx: master process "); is {
		arguments = strings.Fields(rewritten)
	}
	file := ""
	for i := 1; i < len(arguments); i++ {
		letters, isOption := strings.CutPrefix(arguments[i], "-")
		if !isOption {
			continue
		}
		at := strings.IndexAny(letters, "cegps") // those with a value
		if at < 0 {
			continue
		}
		value := letters[at+1:]
		if value == "" && i+1 < len(arguments) {
			i++
			value = arguments[i]
		}
		if letters[at] == 'c' {
			file = value
		}
	}
	return []string{file}
}

// haproxyValued are HAProxy's other options that take the next argument, so that it is not
// read as an option.
var haproxyValued = []string{"-C", "-L", "-N", "-S", "-cc", "-m", "-n", "-p", "-x"}

func haproxyNamed(arguments []string) []string {
	files := []string{}
	for i := 1; i < len(arguments); i++ {
		switch argument := arguments[i]; {
		case argument == "--":
			return append(files, arguments[i+1:]...)
		case argument == "-f" && i+1 < len(arguments):
			i++
			files = append(files, arguments[i])
		case slices.Contains(haproxyValued, argument):
			i++
		}
	}
	return files
}

func envoyNamed(arguments []string) []string {
	for i := 1; i+1 < len(arguments); i++ {
		if arguments[i] == "-c" || arguments[i] == "--config-path" {
			return arguments[i+1 : i+2]
		}
	}
	return nil
}

func caddyNamed(arguments []string) []string {
	file := ""
	for i := 1; i < len(arguments); i++ {
		argument := arguments[i]
		switch {
		case argument == "--config" || argument == "-c":
			if i+1 < len(arguments) {
				i++
				file = arguments[i]
			}
		case strings.HasPrefix(argument, "--config="):
			file = strings.TrimPrefix(argument, "--config=")
		case strings.HasPrefix(argument, "-c"):
			file = strings.TrimPrefix(strings.TrimPrefix(argument, "-c"), "=")
		}
	}
	return []string{file}
}

// redisNamed gives the first argument, if it is not an option. Once Redis has written its
// own text there, that is not a name: on FreeBSD such a text starts with "redis-server:".
func redisNamed(arguments []string) []string {
	if len(arguments) < 2 || strings.HasSuffix(arguments[0], ":") || strings.HasPrefix(arguments[1], "-") {
		return nil
	}
	return arguments[1:2]
}

// Named are the settings files that running services were told of, by Layout.Name. The files
// of one Start are one configuration.
type Named map[string][]NamedStart

// NamedStart is one way in which a service was started.
type NamedStart struct {
	Program string   // the program's file
	Files   []string // files and folders, in full
}

// NamedIn gives what the running programs were told of. They are the machine's own, or those
// of one container.
func NamedIn(processes []processreport.Process) Named {
	named := Named{}
	for _, process := range processes {
		for _, option := range namedOptions {
			start := NamedStart{Program: process.Program}
			if text := process.Settings[option.setting]; text == "" || json.Unmarshal([]byte(text), &start.Files) != nil {
				continue
			}
			// A service often runs as several processes with one command line.
			if !slices.ContainsFunc(named[option.service], func(have NamedStart) bool {
				return have.Program == start.Program && slices.Equal(have.Files, start.Files)
			}) {
				named[option.service] = append(named[option.service], start)
			}
		}
	}
	return named
}

// Layouts gives the service's layout once for each way it was started, to read the files
// named there and not those in the usual places. A way whose files cannot be read is left
// out: they are gone, or were never seen from here.
func (n Named) Layouts(root string, layout Layout) []Layout {
	found := []Layout{}
	for _, start := range n[layout.Name] {
		files := []string{}
		for _, name := range start.Files {
			files = append(files, layout.namedFiles(root, name)...)
		}
		if len(files) > 0 {
			named := layout
			named.Program, named.named, named.Files = start.Program, files, nil
			found = append(found, named)
		}
	}
	return found
}

// namedFiles gives the file, or those that count in a folder for a service that takes one.
func (l Layout) namedFiles(root, name string) []string {
	info, err := rootfs.Stat(root, name)
	if err != nil {
		return nil
	}
	if !info.IsDir() {
		return []string{name}
	}
	if l.NamedFolder == "" {
		return nil
	}
	entries, err := rootfs.ReadDir(root, name) // sorted by name
	if err != nil {
		return nil
	}
	files := []string{}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), l.NamedFolder) && !strings.HasPrefix(entry.Name(), ".") && len(files) < maxFiles {
			files = append(files, path.Join(name, entry.Name()))
		}
	}
	return files
}

// notCaddyfile says whether a file is Caddy's settings as JSON, which are not read. Only the
// start of a Caddyfile can look the same.
func notCaddyfile(root, file string) bool {
	data, err := rootfs.ReadFile(root, file, maxFile)
	return err == nil && json.Valid(data)
}
