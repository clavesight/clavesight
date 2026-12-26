package serviceconf

// Settings that a service was given on its command line itself, and not in a file:
//
//	postgres -c ssl_groups=X25519, or --ssl_groups=X25519
//	mysqld --tls-version=TLSv1.2, and mariadbd
//	redis-server --tls-protocols TLSv1.2, and valkey-server
//	httpd -D NAME, and exim -DNAME
//	envoy --config-yaml "..."
//	sshd -o "Ciphers aes256-ctr", -h KEY, -c CERTIFICATE and -p PORT
//
// A command line can hold passwords. Only the settings listed here are taken from it, by
// name: those about TLS or SSH, and those that say which files or addresses they go with. Of
// Envoy's text only what is concluded from it is kept, and of Exim's names not their values.
//
// Tried 2026-12-26 with PostgreSQL 18, MySQL 9, Redis 8, Apache 2.4, Exim 4.98 and OpenSSH 10.0:
//
//   - each of them follows its command line and not its files. MySQL's settings saved with SET
//     PERSIST win over both;
//   - with OpenSSH the first value counts, and the host keys given come before the file's. It
//     writes its command line anew, without the quotes;
//   - ProFTPD writes a title over its command line, so its "-D" cannot be seen;
//   - nginx refuses TLS settings in its "-g", so there are none to look for.

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
)

// CommandLine stands in the report where the file of a setting would.
const CommandLine = "the command line"

// Given is one setting from a command line.
type Given struct{ Name, Value string }

// givenOption is how the settings of one service are kept from its command line.
type givenOption struct {
	service  string // as in Named
	programs []string
	setting  string // what they are kept under in Process.Settings
	// keep gives what is kept of the arguments, nil for nothing.
	keep func(arguments []string) any
	// take puts what was kept in the start.
	take func(start *NamedStart, text []byte) error
}

func takeGiven(start *NamedStart, text []byte) error { return json.Unmarshal(text, &start.Given) }

func takeDefined(start *NamedStart, text []byte) error { return json.Unmarshal(text, &start.Defined) }

var givenOptions = []givenOption{
	{service: PostgreSQL.Name, programs: PostgreSQL.Programs, setting: "postgres -c", keep: orNothing(postgresGiven), take: takeGiven},
	{service: MariaDB.Name, programs: MariaDB.Programs, setting: "mysqld --tls", keep: orNothing(mysqlGiven), take: takeGiven},
	{service: Redis.Name, programs: Redis.Programs, setting: "redis-server --tls", keep: orNothing(redisGiven), take: takeGiven},
	{service: Valkey.Name, programs: Valkey.Programs, setting: "valkey-server --tls", keep: orNothing(redisGiven), take: takeGiven},
	{service: Apache.Name, programs: Apache.Programs, setting: "httpd -D", keep: apacheDefined, take: takeDefined},
	{service: Exim.Name, programs: Exim.Programs, setting: "exim -D", keep: eximDefined, take: takeDefined},
	{service: Envoy.Name, programs: Envoy.Programs, setting: "envoy --config-yaml", keep: envoyGiven,
		take: func(start *NamedStart, text []byte) error { return json.Unmarshal(text, &start.envoy) }},
	{service: OpenSSH, programs: []string{"sshd"}, setting: "sshd -o", keep: sshdGiven, take: takeGiven},
}

// readsUsual are the services that read their usual files if they are told of none.
// Redis and Envoy then read none at all.
var readsUsual = []string{PostgreSQL.Name, MariaDB.Name, Apache.Name, Exim.Name}

// orNothing makes an empty list nothing at all.
func orNothing(list func([]string) []Given) func([]string) any {
	return func(arguments []string) any {
		if given := list(arguments); len(given) > 0 {
			return given
		}
		return nil
	}
}

// givenSettings asks for them.
func givenSettings() []processreport.StartSetting {
	settings := []processreport.StartSetting{}
	for _, option := range givenOptions {
		settings = append(settings, processreport.StartSetting{Name: option.setting, Arguments: true, InContainers: true,
			UsedBy: func(program processreport.Program) bool { return slices.Contains(option.programs, program.Name) },
			Value: func(start processreport.Start) string {
				kept := option.keep(start.Arguments)
				if kept == nil {
					return ""
				}
				text, err := json.Marshal(kept)
				if err != nil {
					return ""
				}
				return string(text)
			}})
	}
	return settings
}

// postgresKept are the settings kept of PostgreSQL.
var postgresKept = []string{"ssl", "ssl_groups", "ssl_ecdh_curve", "ssl_min_protocol_version", "ssl_max_protocol_version", "ssl_ciphers",
	"ssl_cert_file", "ssl_key_file", "listen_addresses"}

// postgresOptions reads PostgreSQL's options, which it takes in any capitals, and calls set
// with each setting.
func postgresOptions(arguments []string, set func(name, value string)) {
	for i := 1; i < len(arguments); i++ {
		argument := arguments[i]
		// value is that of a one-letter option: joined to it, or the next argument.
		value := func() string {
			if len(argument) > 2 {
				return argument[2:]
			}
			if i+1 < len(arguments) {
				i++
				return arguments[i]
			}
			return ""
		}
		text := ""
		switch {
		case strings.HasPrefix(argument, "--"):
			text = argument[2:]
		case strings.HasPrefix(argument, "-c"):
			text = value()
		case strings.HasPrefix(argument, "-D"):
			set("data_directory", value())
		case strings.HasPrefix(argument, "-h"):
			set("listen_addresses", value())
		case argument == "-i":
			set("listen_addresses", "*")
		case argument == "-l":
			set("ssl", "on")
		}
		if name, is, found := strings.Cut(text, "="); found {
			set(strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "-", "_"), strings.TrimSpace(is))
		}
	}
}

func postgresGiven(arguments []string) []Given {
	given, folder := []Given{}, ""
	postgresOptions(arguments, func(name, value string) {
		if name == "data_directory" {
			folder = value
		} else if slices.Contains(postgresKept, name) {
			given = append(given, Given{name, value})
		}
	})
	if len(given) > 0 && folder != "" { // it says nothing alone
		given = append(given, Given{"data_directory", folder})
	}
	return given
}

// postgresNamed gives the settings file: the one named, or that of the data folder.
func postgresNamed(arguments []string) []string {
	file, folder := "", ""
	postgresOptions(arguments, func(name, value string) {
		switch name {
		case "config_file":
			file = value
		case "data_directory":
			folder = value
		}
	})
	if file == "" && folder != "" {
		file = strings.TrimSuffix(folder, "/") + "/postgresql.conf"
	}
	return []string{file}
}

// mysqlKept are the settings kept of MySQL and MariaDB. Those of the first list can start
// with the name of one of its ports, or of the connection to another MySQL.
var (
	mysqlKept = []string{"tls_version", "tls_kex", "force_pqc", "ssl_cipher", "tls_ciphersuites", "ssl_cert", "ssl_key", "bind_address"}
	mysqlFor  = []string{"admin_", "mysqlx_", "replication_"}
	mysqlAlso = []string{"admin_address", "skip_networking", "skip_mysqlx", "mysqlx", "datadir", "persisted_globals_load",
		"group_replication_group_name", "group_replication_communication_stack", "group_replication_ssl_mode", "group_replication_recovery_use_ssl",
		"group_replication_local_address", "group_replication_tls_kex", "group_replication_recovery_tls_version"}
)

func keptOfMySQL(name string) bool {
	if slices.Contains(mysqlAlso, name) || slices.Contains(mysqlKept, name) {
		return true
	}
	return slices.ContainsFunc(mysqlFor, func(prefix string) bool {
		rest, found := strings.CutPrefix(name, prefix)
		return found && slices.Contains(mysqlKept, rest)
	})
}

// mysqlGiven reads options as in a settings file: "-" and "_" are the same, and "loose_",
// "skip_", "disable_" and "enable_" can come before a name.
func mysqlGiven(arguments []string) []Given {
	given := []Given{}
	for i := 1; i < len(arguments); i++ {
		option, long := strings.CutPrefix(arguments[i], "--")
		if !long {
			continue
		}
		name, value, joined := strings.Cut(option, "=")
		name = strings.TrimPrefix(strings.ReplaceAll(name, "-", "_"), "loose_")
		for prefix, means := range map[string]string{"skip_": "OFF", "disable_": "OFF", "enable_": "ON"} {
			if rest, found := strings.CutPrefix(name, prefix); found && !keptOfMySQL(name) {
				name, value, joined = rest, means, true
			}
		}
		if !keptOfMySQL(name) {
			continue
		}
		if !joined && i+1 < len(arguments) && !strings.HasPrefix(arguments[i+1], "-") {
			i++
			value = arguments[i]
		}
		given = append(given, Given{name, value})
	}
	return given
}

// mysqlNamed gives the file that is read in place of the usual ones.
func mysqlNamed(arguments []string) []string {
	for i, argument := range arguments {
		if file, found := strings.CutPrefix(argument, "--defaults-file="); found && i > 0 {
			return []string{file}
		}
	}
	return nil
}

// redisKept are the settings kept of Redis and Valkey.
var redisKept = []string{"tls-protocols", "tls-groups", "tls-ciphers", "tls-ciphersuites", "tls-port", "tls-replication", "tls-cluster", "bind", "dir",
	"tls-cert-file", "tls-key-file", "tls-alt-cert-file", "tls-alt-key-file", "tls-client-cert-file", "tls-client-key-file"}

// redisGiven: each option takes what follows it, up to the next one.
func redisGiven(arguments []string) []Given {
	given, keeping := []Given{}, false
	for i := 1; i < len(arguments); i++ {
		if name, option := strings.CutPrefix(arguments[i], "--"); option {
			name = strings.ToLower(name)
			if keeping = slices.Contains(redisKept, name); keeping {
				given = append(given, Given{Name: name})
			}
		} else if keeping {
			last := &given[len(given)-1]
			last.Value = strings.TrimSpace(last.Value + " " + arguments[i])
		}
	}
	return given
}

// apacheDefined gives the names defined. That there are none is worth keeping too: what a
// name that is not there switches off is then known to be off.
func apacheDefined(arguments []string) any {
	for i, argument := range arguments {
		// "-c" and "-C" hold a line of settings, which can define names as well.
		if i > 0 && (strings.HasPrefix(argument, "-c") || strings.HasPrefix(argument, "-C")) {
			return nil
		}
	}
	return definedBy(arguments)
}

// eximDefined gives the names without their values, which can be anything.
func eximDefined(arguments []string) any {
	names := []string{}
	for _, argument := range arguments {
		if macro, found := strings.CutPrefix(argument, "-D"); found {
			if name, _, _ := strings.Cut(macro, "="); name != "" {
				names = append(names, strings.TrimSpace(name))
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	return names
}

// envoyGiven reads the text as one of Envoy's files, and keeps the result if it has TLS.
func envoyGiven(arguments []string) any {
	texts := after(arguments, "--config-yaml")
	if len(texts) == 0 || len(texts[0]) > maxFile {
		return nil
	}
	config, hasTLS := envoyConfig(texts[0])
	if !hasTLS {
		return nil
	}
	config.Path = CommandLine
	for _, tls := range []*EnvoyTLS{&config.TCP, &config.HTTP3, &config.Upstream, &config.UpstreamHTTP3} {
		for i := range tls.Options {
			tls.Options[i].Line = 0 // of a text that nobody sees
		}
	}
	if config.Switch != nil {
		config.Switch.Line = 0
	}
	return config
}

// sshdKept are the settings kept of sshd: its keys, and what it and its users agree on.
var sshdKept = []string{"kexalgorithms", "ciphers", "macs", "hostkeyalgorithms", "hostkey", "hostcertificate", "pubkeyacceptedalgorithms",
	"pubkeyacceptedkeytypes", "casignaturealgorithms", "hostbasedacceptedalgorithms", "hostbasedacceptedkeytypes", "requiredrsasize",
	"pubkeyauthentication", "authenticationmethods", "trustedusercakeys", "authorizedkeysfile", "port"}

// sshdGiven gives the settings of an sshd that listens, which can be none: two that differ
// must be told apart. One that serves a single connection gives nothing.
func sshdGiven(arguments []string) any {
	const title = "sshd: "
	whole := strings.Join(arguments, " ")
	if strings.HasPrefix(whole, title) && !strings.Contains(whole, "[listener]") {
		return nil
	}
	arguments = rewritten(arguments, title)
	given := []Given{}
	keep := func(name, value string) {
		name, value = strings.ToLower(strings.TrimSpace(name)), strings.Trim(strings.TrimSpace(value), `"`)
		if slices.Contains(sshdKept, name) && value != "" {
			given = append(given, Given{name, value})
		}
	}
	options(arguments, sshdValued, func(letter byte, value string, next func() string) {
		switch letter {
		case 'h':
			keep("hostkey", value)
		case 'c':
			keep("hostcertificate", value)
		case 'p':
			keep("port", value)
		case 'o': // "Name=value", or "Name value", which is two arguments once the quotes are gone
			if end := strings.IndexAny(value, "= \t"); end >= 0 {
				keep(value[:end], value[end+1:])
			} else {
				keep(value, next())
			}
		}
	})
	return given
}
