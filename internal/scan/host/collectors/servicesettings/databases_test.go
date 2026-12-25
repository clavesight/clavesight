package servicesettings

import (
	"reflect"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

// summary writes each setting as "name value [default] [local] [restricts]".
func summary(root string) []string {
	got := []string{}
	for _, s := range read(root) {
		line := s.Service + " " + s.Version + " " + s.Name + " " + s.Value
		if s.Default {
			line += " default"
		}
		if s.LocalOnly {
			line += " local"
		}
		if len(servicesettings.Restrictions(&hostreport.Report{ServiceSettings: []servicereport.Setting{s}})) > 0 {
			line += " restricts"
		}
		got = append(got, line)
	}
	return got
}

func TestPostgreSQL(t *testing.T) {
	const data = "/var/lib/pgsql/data/"
	for _, test := range []struct {
		name, version, config, auto string
		want                        []string
	}{
		{"no TLS", "16", "listen_addresses = '*'\n", "", []string{}},
		{"old, local by default", "16", "ssl = on\n", "",
			[]string{"PostgreSQL 16 ssl_ecdh_curve prime256v1 default local restricts"}},
		{"18 by default", "18", "ssl = on\nlisten_addresses = '*'\t\t# all\n", "",
			[]string{"PostgreSQL 18 ssl_groups X25519:prime256v1 default restricts"}},
		{"18 set, the last value and ALTER SYSTEM winning", "18",
			"ssl = on\nssl_groups = 'prime256v1'\nssl_groups = 'secp384r1'\nlisten_addresses = 'localhost,192.0.2.1'\n",
			"ssl_groups = 'X25519MLKEM768:prime256v1'\n",
			[]string{"PostgreSQL 18 ssl_groups X25519MLKEM768:prime256v1"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "/usr/bin/postgres", "")
			write(t, root, data+"PG_VERSION", test.version+"\n")
			write(t, root, data+"postgresql.conf", test.config)
			write(t, root, data+"postgresql.auto.conf", test.auto)
			if got := summary(root); !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %q\nwant %q", got, test.want)
			}
		})
	}
}

func TestMySQL(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/local/libexec/mysqld", "")
	write(t, root, "/var/db/mysql/mysql_upgrade_history", `{"upgrade_history":[{"version":"8.4.13"}]}`)
	// With no configuration file, MySQL still has its own groups.
	want := []string{"MySQL 8.4.13 key_exchange_groups P-256, P-384, P-521 default restricts"}
	if got := summary(root); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}

	write(t, root, "/usr/local/libexec/mariadbd", "")
	write(t, root, "/etc/my.cnf", "[client]\ntls-version = TLSv1\n[mysqld]\nbind-address = 127.0.0.1\ntls-version = TLSv1.2\n")
	want = []string{"MariaDB  tls_version TLSv1.2 local restricts"}
	if got := summary(root); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// Settings saved with SET PERSIST, in files as MySQL 8.4.13 and 26.7 wrote them. They win
// over the configuration, unless that switches them off.
func TestMySQLSaved(t *testing.T) {
	const saved = `{"Version": 2, "mysql_static_variables": {"tls_version": {"Value": "TLSv1.2", "Metadata": {"Host": "", "User": "root", "Timestamp": 1798155751805412}}, "mysqlx_bind_address": {"Value": "127.0.0.1", "Metadata": {"Host": "", "User": "root", "Timestamp": 1798155752124976}}}, "mysql_dynamic_variables": {"tls_kex": {"Value": "X25519", "Metadata": {"Host": "", "User": "root", "Timestamp": 1798155752204231}}, "max_connections": {"Value": "9", "Metadata": {}}}}`
	const both, kex = "tls_version TLSv1.2 restricts", "tls_kex X25519 restricts"
	for name, test := range map[string]struct {
		config, saved string
		want          []string
	}{
		"with no configuration":    {"", saved, []string{both, kex}},
		"over the configuration":   {"tls_version = TLSv1.2,TLSv1.3\ntls_kex = X25519MLKEM768\n", saved, []string{both, kex}},
		"the X Protocol is inside": {"bind_address = 127.0.0.1\n", saved, []string{"tls_version TLSv1.2 local restricts", "tls_kex X25519 local restricts"}},
		"switched off":             {"persisted-globals-load = OFF\ntls_version = TLSv1.3\n", saved, []string{"tls_version TLSv1.3"}},
		"left on":                  {"persisted_globals_load = ON\n", saved, []string{both, kex}},
		"damaged":                  {"tls_version = TLSv1.3\n", saved[:90], []string{"tls_version TLSv1.3"}},
		"not as expected":          {"tls_version = TLSv1.3\n", `{"mysql_static_variables": {"tls_version": "TLSv1.2", "tls_kex": {"Value": 5}}, "x": null}`, []string{"tls_version TLSv1.3"}},
	} {
		expect(t, name, map[string]string{"/usr/sbin/mysqld": "", "/var/lib/mysql/mysql_upgrade_history": `{"upgrade_history":[{"version":"26.7.0"}]}`,
			"/var/lib/mysql/mysqld-auto.cnf": test.saved, "/etc/my.cnf": "[mysqld]\n" + test.config}, test.want...)
	}

	// A folder of its own, with no history of versions. MariaDB has no such file.
	files := map[string]string{"/usr/sbin/mysqld": "", "/srv/db/mysqld-auto.cnf": saved, "/etc/my.cnf": "[mysqld]\ndatadir = /srv/db\n"}
	expect(t, "a folder of its own", files, both, kex)
	files["/usr/sbin/mariadbd"] = ""
	expect(t, "MariaDB", files)
}

// A service that takes local connections only does not count.
func TestLocalOnlyNotCounted(t *testing.T) {
	report := &hostreport.Report{ServiceSettings: []servicereport.Setting{
		{Service: "PostgreSQL", Version: "16", Name: "ssl_ecdh_curve", Value: "prime256v1", Default: true, LocalOnly: true},
	}}
	if parts := (servicesettings.Subject{}).Stacks(report); len(parts) != 0 {
		t.Errorf("got %+v", parts)
	}
	report.ServiceSettings[0].LocalOnly = false
	parts := servicesettings.Subject{}.Stacks(report)
	if len(parts) != 1 || !strings.Contains(parts[0].Why, "upgrade to PostgreSQL 18") {
		t.Errorf("got %+v", parts)
	}
}

// MySQL's three ports, each case as tried with 8.4.13 and 26.10.
func TestMySQLPorts(t *testing.T) {
	const own = "admin_address = 192.0.2.1\nadmin_ssl_cert = a.pem\nadmin_ssl_key = a.key\n"
	const inside = "bind_address = 127.0.0.1\n"
	const insideX = "mysqlx_bind_address = 127.0.0.1,::1\n"
	for name, test := range map[string]struct {
		config string
		want   []string
	}{
		"the X Protocol is open to all":       {inside + "tls_version = TLSv1.2\n", []string{"tls_version TLSv1.2 restricts"}},
		"both are inside":                     {inside + insideX + "tls_version = TLSv1.2\n", []string{"tls_version TLSv1.2 local restricts"}},
		"no X Protocol":                       {inside + "mysqlx = 0\ntls_version = TLSv1.2\n", []string{"tls_version TLSv1.2 local restricts"}},
		"no X Protocol, the other way":        {inside + "skip-mysqlx\ntls_version = TLSv1.2\n", []string{"tls_version TLSv1.2 local restricts"}},
		"no network at all":                   {"skip_networking\nadmin_address = 192.0.2.1\ntls_version = TLSv1.2\n", []string{"tls_version TLSv1.2 local restricts"}},
		"the X Protocol's own groups":         {"loose_mysqlx-tls-kex = X25519\n", []string{"mysqlx_tls_kex X25519 restricts"}},
		"its own instead of the main ones":    {inside + "tls_kex = X25519\nmysqlx_tls_kex = X25519MLKEM768\n", []string{"tls_kex X25519 local restricts", "mysqlx_tls_kex X25519MLKEM768"}},
		"what a replica offers":               {inside + "replication-tls-kex = X25519\n", []string{"replication_tls_kex X25519 restricts"}},
		"a replica with no open port":         {"skip_networking\nreplication_tls_kex = X25519MLKEM768\n", []string{"replication_tls_kex X25519MLKEM768"}},
		"groups of an X Protocol that is off": {"mysqlx = OFF\nmysqlx_tls_kex = X25519\n", nil},
		"administration's own":                {own + "admin_tls_version = TLSv1.2\nadmin_tls_kex = X25519\n", []string{"admin_tls_version TLSv1.2 restricts", "admin_tls_kex X25519 restricts"}},
		"administration's own, inside":        {"admin_address = ::1\nadmin_ssl_cert = a.pem\nadmin_tls_kex = X25519\n", []string{"admin_tls_kex X25519 local restricts"}},
		"administration with no certificate":  {"admin_address = 192.0.2.1\nadmin_tls_kex = X25519\n", nil},
		"no administration port":              {"admin_ssl_cert = a.pem\nadmin_tls_kex = X25519\n", nil},
		"administration with the main ones":   {inside + insideX + "admin_address = 192.0.2.1\ntls_kex = X25519\n", []string{"tls_kex X25519 restricts"}},
		"post-quantum only":                   {inside + insideX + "force-pqc\n", []string{"force_pqc  local"}},
		"for the X Protocol too":              {inside + "force_pqc = ON\n", []string{"force_pqc ON"}},
		"for the X Protocol alone":            {insideX + "mysqlx_force_pqc = 1\n", []string{"mysqlx_force_pqc 1 local"}},
		"for an X Protocol that is off":       {"mysqlx = 0\nmysqlx_force_pqc = ON\n", nil},
		"for administration":                  {own + "admin_force_pqc = ON\n", []string{"admin_force_pqc ON"}},
		"administration has no certificate":   {"admin_address = 192.0.2.1\nadmin_force_pqc = ON\n", nil},
		"for a replica":                       {inside + "replication_force_pqc = ON\n", []string{"replication_force_pqc ON"}},
		"post-quantum only, but a mixed list": {"force_pqc = ON\ntls_kex = X25519MLKEM768:X25519\n", []string{"tls_kex X25519MLKEM768:X25519 restricts", "force_pqc ON"}},
		"administration without them":         {inside + insideX + own + "tls_kex = X25519\n", []string{"tls_kex X25519 local restricts"}},
	} {
		expect(t, name, map[string]string{"/usr/sbin/mysqld": "", "/var/lib/mysql/mysql_upgrade_history": `{"upgrade_history":[{"version":"26.10.0"}]}`,
			"/etc/my.cnf": "[mysqld]\n" + test.config}, test.want...)
	}

	// MariaDB has the main port only, and the list built into MySQL 8 is on all three.
	expect(t, "MariaDB", map[string]string{"/usr/sbin/mariadbd": "", "/etc/my.cnf": "[mysqld]\n" + inside + "tls_version = TLSv1.2\n"},
		"tls_version TLSv1.2 local restricts")
	for config, local := range map[string]string{inside: "", inside + insideX: " local"} {
		expect(t, config, map[string]string{"/usr/sbin/mysqld": "", "/var/lib/mysql/mysql_upgrade_history": `{"upgrade_history":[{"version":"8.4.13"}]}`,
			"/etc/my.cnf": "[mysqld]\n" + config}, "key_exchange_groups P-256, P-384, P-521 default"+local+" restricts")
	}
}

// The members of a replication group, each case as tried with pairs of servers.
func TestMySQLGroup(t *testing.T) {
	const (
		in       = "loose-group_replication_group_name = aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\n"
		groups   = "loose-group-replication-tls-kex = X25519\n"
		versions = "group_replication_recovery_tls_version = TLSv1.2\n"
		xcom     = "group_replication_communication_stack = XCOM\n"
		plain    = "group_replication_ssl_mode = DISABLED\n"
		noFetch  = "group_replication_recovery_use_ssl = OFF\n"

		groupsRow   = "group_replication_tls_kex X25519 restricts"
		versionsRow = "group_replication_recovery_tls_version TLSv1.2 restricts"
		xcomRow     = servicereport.MySQLXComGroups + " X25519, P-256, X448, P-521, P-384 default restricts"
		builtIn     = "key_exchange_groups P-256, P-384, P-521 default restricts"
	)
	for name, test := range map[string]struct {
		version, config string
		want            []string
	}{
		"in no group":                     {"26.7.0", groups + versions + xcom, nil},
		"new, with its defaults":          {"26.7.0", in, nil},
		"new, with settings":              {"26.7.0", in + groups + versions, []string{groupsRow, versionsRow}},
		"new, over XCom":                  {"26.7.0", in + groups + xcom, []string{groupsRow, xcomRow}},
		"new, XCom, fetching without TLS": {"26.7.0", in + groups + xcom + noFetch, []string{xcomRow}},
		"new, messages not encrypted":     {"26.7.0", in + groups + xcom + plain, []string{groupsRow}},
		"new, nothing encrypted":          {"26.7.0", in + groups + plain + noFetch, nil},
		"new, by number":                  {"26.7.0", in + xcom + "group_replication_ssl_mode = 0\n", nil},
		"all on this machine": {"26.7.0", in + xcom + "group_replication_local_address = 127.0.0.1:33061\n",
			[]string{strings.Replace(xcomRow, " default", " default local", 1)}},
		"not on this machine alone": {"26.7.0", in + xcom + "group_replication_local_address = db1:33061\n", []string{xcomRow}},
		"release not known":         {"", in + groups, []string{groupsRow}},
		"9.7 with its defaults":     {"9.7.4", in, []string{xcomRow, builtIn}},
		"9.5 with its defaults":     {"9.5.0", in, []string{xcomRow, builtIn}},
		"9.4 with its defaults":     {"9.4.0", in, []string{builtIn}},
		"8.4 with its defaults":     {"8.4.13", in + versions, []string{builtIn}},
		"8.4, encrypted":            {"8.4.13", in + "group_replication_ssl_mode = REQUIRED\n", []string{xcomRow, builtIn}},
		"8.4, over MySQL's own":     {"8.4.13", in + versions + "group_replication_ssl_mode = REQUIRED\ngroup_replication_communication_stack = mysql\n", []string{versionsRow, builtIn}},
	} {
		files := map[string]string{"/usr/sbin/mysqld": "", "/etc/my.cnf": "[mysqld]\n" + test.config}
		if test.version != "" {
			files["/var/lib/mysql/mysql_upgrade_history"] = `{"upgrade_history":[{"version":"` + test.version + `"}]}`
		}
		expect(t, name, files, test.want...)
	}

	// As MySQL Shell leaves them: saved by MySQL itself.
	expect(t, "saved", map[string]string{"/usr/sbin/mysqld": "", "/var/lib/mysql/mysql_upgrade_history": `{"upgrade_history":[{"version":"26.7.0"}]}`,
		"/var/lib/mysql/mysqld-auto.cnf": `{"Version": 2, "mysql_static_variables": {"group_replication_group_name": {"Value": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"},
			"group_replication_communication_stack": {"Value": "XCOM"}}, "mysql_dynamic_variables": {"group_replication_tls_kex": {"Value": "X25519"}}}`},
		groupsRow, xcomRow)
	// MariaDB has nothing of the kind.
	expect(t, "MariaDB", map[string]string{"/usr/sbin/mariadbd": "", "/etc/my.cnf": "[mysqld]\n" + in + groups + xcom})
}
