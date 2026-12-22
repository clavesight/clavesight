package servicesettings

import (
	"reflect"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// summary writes each setting as "name value [default] [local] [restricts]".
func summary(root string) []string {
	got := []string{}
	for _, s := range Read(root) {
		line := s.Service + " " + s.Version + " " + s.Name + " " + s.Value
		if s.Default {
			line += " default"
		}
		if s.LocalOnly {
			line += " local"
		}
		if len(Restrictions(&hostreport.Report{ServiceSettings: []servicereport.Setting{s}})) > 0 {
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

// A service that takes local connections only does not count.
func TestLocalOnlyNotCounted(t *testing.T) {
	report := &hostreport.Report{ServiceSettings: []servicereport.Setting{
		{Service: "PostgreSQL", Version: "16", Name: "ssl_ecdh_curve", Value: "prime256v1", Default: true, LocalOnly: true},
	}}
	if parts := (Subject{}).Stacks(report); len(parts) != 0 {
		t.Errorf("got %+v", parts)
	}
	report.ServiceSettings[0].LocalOnly = false
	parts := Subject{}.Stacks(report)
	if len(parts) != 1 || !strings.Contains(parts[0].Why, "upgrade to PostgreSQL 18") {
		t.Errorf("got %+v", parts)
	}
}
