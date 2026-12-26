package serviceconf

// Settings files that a service was told of when it was started, which can be anywhere:
//
//	nginx -c FILE
//	haproxy -f FILE-OR-FOLDER, more than once, or haproxy -- FILE FILE
//	envoy -c FILE, or --config-path FILE
//	caddy run --config FILE, or -c FILE
//	redis-server FILE, and valkey-server FILE
//	apache2 -f FILE, or httpd -f FILE
//	mosquitto -c FILE, or --config-file FILE
//	stunnel FILE
//	sshd -f FILE
//	postgres -D FOLDER, or -c config_file=FILE
//	mysqld --defaults-file=FILE, and mariadbd
//
// Traefik's are in traefikstart.go.
//
// Only the names of these files are taken from a command line, which can hold passwords.
// Settings that are given there themselves are in given.go.
//
// How each program reads its options was tried 2026-12-26 with nginx 1.31, HAProxy 3.5,
// Envoy 1.36, Caddy 2.11, Redis 8 and Valkey 9:
//
//   - nginx writes its command line anew, as one text ("nginx: master process nginx -c
//     /srv/n.conf"), so a name with a space in it is not found. It takes a name that is not
//     full from the folder that -p names, or without one from a folder it was built with,
//     which is not known: such a name is left out;
//   - HAProxy reads all it is given as one configuration, and of a folder the files that
//     end in ".cfg", by name, without those that start with a dot;
//   - Envoy takes no "=" and refuses the option twice. Caddy uses the last one. If it is
//     given none, it reads "Caddyfile" in the folder it was started in, if there is one, and
//     not the file in /etc/caddy, which only its packages' service names;
//   - Redis and Valkey put their address where their command line was, unless they are told
//     not to ("set-proc-title no"). On Linux, package running finds what they were started
//     with elsewhere.
//
// And with Apache 2.4.72, Mosquitto 2.0.21, stunnel 5.74 and OpenSSH 10.0:
//
//   - Apache takes a name that is not full from the folder it was built with or told of: such
//     a name is left out. Names in the file start from its "ServerRoot" line or, without one,
//     from the folder built in, and not from the file's own folder;
//   - sshd writes its command line anew ("sshd: /usr/sbin/sshd -f FILE [listener] ..."). What
//     the file includes, and the host keys if it names none, are still in the usual folder;
//   - stunnel and sshd go to "/" once they have started, so a name that is not full is not
//     found afterwards.

import (
	"encoding/json"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// OpenSSH is its server's name in Named. Package sysconfig reads the settings.
const OpenSSH = "OpenSSH"

// namedOption is how one service is told of its settings files.
type namedOption struct {
	service string
	// programs are the names that its file can have.
	programs []string
	setting  string // what the names are kept under in Process.Settings
	// files takes the names from the arguments, as written.
	files func(arguments []string) []string
	// start is used in place of files where the names depend on more than the arguments: on
	// these variables, or the folder.
	start     func(start processreport.Start) []string
	variables []string
	// fullOnly says that a name that is not full does not start from the folder the
	// program was started in.
	fullOnly bool
}

var namedOptions = []namedOption{
	{service: Nginx.Name, programs: []string{"nginx"}, setting: "nginx -c", files: nginxNamed, fullOnly: true},
	{service: HAProxy.Name, programs: []string{"haproxy"}, setting: "haproxy -f", files: haproxyNamed},
	{service: Envoy.Name, programs: []string{"envoy"}, setting: "envoy -c", files: envoyNamed},
	{service: Caddy.Name, programs: []string{"caddy"}, setting: "caddy --config", start: caddyNamed, variables: []string{"XDG_CONFIG_HOME", "HOME"}},
	{service: Redis.Name, programs: Redis.Programs, setting: "redis-server FILE", files: redisNamed},
	{service: Valkey.Name, programs: Valkey.Programs, setting: "valkey-server FILE", files: redisNamed},
	{service: Apache.Name, programs: Apache.Programs, setting: "httpd -f", files: apacheNamed, fullOnly: true},
	{service: Mosquitto.Name, programs: Mosquitto.Programs, setting: "mosquitto -c", files: mosquittoNamed},
	{service: Stunnel.Name, programs: Stunnel.Programs, setting: "stunnel FILE", files: firstNamed},
	{service: OpenSSH, programs: []string{"sshd"}, setting: "sshd -f", files: sshdNamed},
	{service: PostgreSQL.Name, programs: PostgreSQL.Programs, setting: "postgres -D", files: postgresNamed, fullOnly: true},
	{service: MariaDB.Name, programs: MariaDB.Programs, setting: "mysqld --defaults-file", files: mysqlNamed},
}

// folderOptions are the services where names inside the settings start from the folder that the
// program was started in, and what that folder is kept under. (Traefik's is in traefikstart.go.)
var folderOptions = []struct{ service, program, setting string }{
	{Envoy.Name, "envoy", "envoy folder"},
	{Caddy.Name, "caddy", "caddy folder"},
}

// NamedSettings asks for the names of the files, of the services above, and for the settings
// of given.go.
func NamedSettings() []processreport.StartSetting {
	settings := traefikStartSettings()
	for _, option := range namedOptions {
		settings = append(settings, processreport.StartSetting{Name: option.setting, Variables: option.variables, Arguments: true, InContainers: true,
			UsedBy: func(program processreport.Program) bool { return slices.Contains(option.programs, program.Name) },
			Value:  option.value})
	}
	for _, option := range folderOptions {
		settings = append(settings, processreport.StartSetting{Name: option.setting, InContainers: true,
			UsedBy: func(program processreport.Program) bool { return program.Name == option.program },
			Value:  func(start processreport.Start) string { return start.Folder }})
	}
	return append(settings, givenSettings()...)
}

// value gives the names in full, as a JSON list, "" for none.
func (o namedOption) value(start processreport.Start) string {
	full, names := []string{}, []string{}
	if o.start != nil {
		names = o.start(start)
	} else {
		names = o.files(start.Arguments)
	}
	for _, name := range names {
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

// lastValue gives the value of a one-letter option, the last if it is there more than once.
// One letter can follow another ("-tc FILE"), and a value can follow its letter at once.
// valued are the letters that take a value, so that no value is read as an option.
func lastValue(arguments []string, letter byte, valued string) []string {
	found := ""
	options(arguments, valued, func(is byte, value string, _ func() string) {
		if is == letter {
			found = value
		}
	})
	return []string{found}
}

// options calls visit with each one-letter option that takes a value. next gives the argument
// after that value, for a value that is in two parts.
func options(arguments []string, valued string, visit func(letter byte, value string, next func() string)) {
	i := 0
	next := func() string {
		if i+1 >= len(arguments) {
			return ""
		}
		i++
		return arguments[i]
	}
	for i = 1; i < len(arguments); i++ {
		letters, isOption := strings.CutPrefix(arguments[i], "-")
		if !isOption {
			continue
		}
		at := strings.IndexAny(letters, valued)
		if at < 0 {
			continue
		}
		value := letters[at+1:]
		if value == "" {
			value = next()
		}
		visit(letters[at], value, next)
	}
}

// rewritten gives the arguments of a program that has written its command line anew as one
// text, with a title before it. The system gives that text whole (Linux) or split at the
// spaces (FreeBSD). Any other command line is given as it is.
func rewritten(arguments []string, title string) []string {
	if text, is := strings.CutPrefix(strings.Join(arguments, " "), title); is {
		return strings.Fields(text)
	}
	return arguments
}

func nginxNamed(arguments []string) []string {
	const valued = "cegps"
	arguments = rewritten(arguments, "nginx: master process ")
	file, folder := lastValue(arguments, 'c', valued)[0], lastValue(arguments, 'p', valued)[0]
	if file != "" && path.IsAbs(folder) && !path.IsAbs(file) {
		file = path.Join(folder, file)
	}
	return []string{file}
}

func apacheNamed(arguments []string) []string { return lastValue(arguments, 'f', "CDEcdefk") }

// sshdValued are the options of sshd that take a value.
const sshdValued = "CEbcfghkopu"

func sshdNamed(arguments []string) []string {
	return lastValue(rewritten(arguments, "sshd: "), 'f', sshdValued)
}

// mosquittoNamed: Mosquitto takes neither "-cFILE" nor "--config-file=FILE".
func mosquittoNamed(arguments []string) []string { return after(arguments, "-c", "--config-file") }

func envoyNamed(arguments []string) []string { return after(arguments, "-c", "--config-path") }

// after gives the argument that follows the first of these options.
func after(arguments []string, options ...string) []string {
	for i := 1; i+1 < len(arguments); i++ {
		if slices.Contains(options, arguments[i]) {
			return arguments[i+1 : i+2]
		}
	}
	return nil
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

// caddyNamed gives the files that Caddy uses the first of that is there. With --resume that is
// what it saved when it last ran, whatever --config says.
func caddyNamed(start processreport.Start) []string {
	arguments, file, runs, resumes := start.Arguments, "", false, false
	for i := 1; i < len(arguments); i++ {
		argument := arguments[i]
		switch {
		case argument == "run":
			runs = true // and none of its other commands, which take no such file by themselves
		case argument == "--resume" || argument == "-r":
			resumes = true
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
	if !runs { // "caddy start" goes on as "caddy run"
		return []string{file}
	}
	if file == "" {
		file = "Caddyfile"
	}
	if resumes {
		folder := start.Variables["XDG_CONFIG_HOME"]
		if home := start.Variables["HOME"]; folder == "" && home != "" {
			folder = home + "/.config"
		}
		return []string{path.Join(folder, "caddy/autosave.json"), file}
	}
	return []string{file}
}

// firstNamed gives the first argument, if it is not an option. Once Redis has written its
// own text there, that is not a name: on FreeBSD such a text starts with "redis-server:".
func firstNamed(arguments []string) []string {
	if len(arguments) < 2 || strings.HasSuffix(arguments[0], ":") || strings.HasPrefix(arguments[1], "-") {
		return nil
	}
	return arguments[1:2]
}

// redisNamed is firstNamed for the server, and not for the tool that can be the same file:
// what that is given is a database to check.
func redisNamed(arguments []string) []string {
	if len(arguments) > 0 && strings.Contains(path.Base(arguments[0]), "-check-") {
		return nil
	}
	return firstNamed(arguments)
}

// Named are the settings files that running services were told of, by Layout.Name. The files
// of one Start are one configuration.
type Named map[string][]NamedStart

// NamedStart is one way in which a service was started.
type NamedStart struct {
	Program string   // the program's file
	Files   []string // files and folders, in full
	// Folder is where it was started, for the services of folderOptions, "" if not known.
	Folder string
	// Given are the settings from the command line itself (given.go), in their order.
	Given []Given
	// Defined are the names it defines for conditions, nil if that is not known.
	Defined []string
	envoy   *EnvoyConfig // what Envoy's --config-yaml says
	traefik *TraefikStart
}

// overrides says whether the command line changes what the files say.
func (s NamedStart) overrides() bool {
	return len(s.Given) > 0 || s.Defined != nil || s.envoy != nil
}

// NamedIn gives what the running programs were told of. They are the machine's own, or those
// of one container.
func NamedIn(processes []processreport.Process) Named {
	named := Named{}
	for _, process := range processes {
		started := map[string]*NamedStart{} // by service; a program is of one or none
		take := func(service, setting string, into func(*NamedStart, []byte) error) {
			text := process.Settings[setting]
			if text == "" {
				return
			}
			start := NamedStart{Program: process.Program}
			if have := started[service]; have != nil {
				start = *have
			}
			if into(&start, []byte(text)) == nil {
				started[service] = &start
			}
		}
		for _, option := range namedOptions {
			take(option.service, option.setting, func(start *NamedStart, text []byte) error { return json.Unmarshal(text, &start.Files) })
		}
		for _, option := range givenOptions {
			take(option.service, option.setting, option.take)
		}
		for _, option := range folderOptions {
			if start := started[option.service]; start != nil {
				start.Folder = process.Settings[option.setting]
			}
		}
		if start := traefikStart(process); start != nil {
			started[Traefik.Name] = &NamedStart{Program: process.Program, traefik: start}
		}
		for service, start := range started {
			// A service often runs as several processes with one command line.
			if !slices.ContainsFunc(named[service], func(have NamedStart) bool { return reflect.DeepEqual(have, *start) }) {
				named[service] = append(named[service], *start)
			}
		}
	}
	return named
}

// Layouts gives the service's layout once for each way it was started, to read the files
// named there and not those in the usual places, with the settings given there. A way whose
// files cannot be read is left out: they are gone, or were never seen from here.
func (n Named) Layouts(root string, layout Layout) []Layout {
	found := []Layout{}
	for _, start := range n[layout.Name] {
		files := []string{}
		for _, name := range start.Files {
			files = append(files, layout.namedFiles(root, name)...)
		}
		named := layout
		named.Program, named.given, named.defined, named.envoy = start.Program, start.Given, start.Defined, start.envoy
		named.started = start.Folder
		switch {
		case len(files) > 0:
			if layout.Name == Caddy.Name {
				files = files[:1]
			}
			named.named, named.Files = files, nil
			if layout.Name == Apache.Name {
				named.namedBase = layout.apacheBase(root, files[0])
				// How the unit starts it says nothing of this start.
				named.Conditions = []Start{{}}
			}
		case len(start.Files) > 0 || !start.overrides():
			continue
		case !slices.Contains(readsUsual, layout.Name):
			named.Files = nil
		case !strings.HasPrefix(start.Program, "/usr/"):
			continue // a copy with its files in a place that is not known
		}
		found = append(found, named)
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

// serverRoot is Apache's line for the folder that the names in its files start from.
var serverRoot = regexp.MustCompile(`(?im)^[ \t]*ServerRoot[ \t]+"?(/[^"\s]*)`)

// apacheBase gives that folder for a file that Apache was told of. Without the line it is the
// one built into the program, which the usual files that are there tell.
func (l Layout) apacheBase(root, file string) string {
	if data, err := rootfs.ReadFile(root, file, maxFile); err == nil {
		if match := serverRoot.FindSubmatch(data); match != nil {
			return path.Clean(string(match[1]))
		}
	}
	for _, usual := range l.Files {
		if _, err := rootfs.Stat(root, usual.Glob); err == nil {
			if usual.Base != "" {
				return usual.Base
			}
			return path.Dir(usual.Glob)
		}
	}
	return path.Dir(file)
}
