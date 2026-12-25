package certificates

import (
	"slices"
	"testing"
)

// The certificates of MySQL's three ports are told apart, and only the last named for
// each counts.
func TestMySQLPortCertificates(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/my.cnf", []byte("[mysqld]\nssl_cert = /a/main.pem\nadmin_ssl_cert = /a/old.pem\nadmin-ssl-cert = /a/admin.pem\n"+
		"admin_ssl_key = /a/admin.key\nloose_mysqlx_ssl_cert = /a/x.pem\n"))
	got := []string{}
	for _, use := range ReadServices(root) {
		got = append(got, use.Service+" "+use.Certificate+" "+use.Key)
	}
	slices.Sort(got)
	want := []string{"MariaDB/MySQL /a/admin.pem /a/admin.key", "MariaDB/MySQL /a/main.pem ", "MariaDB/MySQL /a/x.pem "}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

// The certificates saved with SET PERSIST win over the configuration's, for the port each
// is for, and nothing else is taken from the file.
func TestMySQLSavedCertificates(t *testing.T) {
	const config = "[mysqld]\nssl_cert = /a/main.pem\nssl_key = /a/main.key\nadmin_ssl_cert = /a/admin.pem\n"
	// As MySQL 26.10 writes it, with the times left out.
	const saved = `{"Version": 2, "mysql_static_variables": {"ssl_key": {"Value": "/s/k.pem", "Metadata": {"User": "root"}}, ` +
		`"ssl_cert": {"Value": "/s/c.pem", "Metadata": {"User": "root"}}, "mysqlx_ssl_cert": {"Value": "x.pem", "Metadata": {}}}}`
	one := func(name, value string) string {
		return `{"Version": 2, "mysql_static_variables": {"` + name + `": {"Value": "` + value + `"}}}`
	}
	const file, elsewhere = "/var/lib/mysql/mysqld-auto.cnf", "/data/db/mysqld-auto.cnf"
	admin := "/a/admin.pem  /etc/my.cnf"
	for name, test := range map[string]struct {
		config, file, saved string
		want                []string
	}{
		"nothing saved":        {config, file, "", []string{"/a/main.pem /a/main.key /etc/my.cnf", admin}},
		"all kinds":            {config, file, saved, []string{"/s/c.pem /s/k.pem " + file, admin, "/var/lib/mysql/x.pem  " + file}},
		"no configuration":     {"", "/var/db/mysql/mysqld-auto.cnf", saved, []string{"/s/c.pem /s/k.pem /var/db/mysql/mysqld-auto.cnf", "/var/db/mysql/x.pem  /var/db/mysql/mysqld-auto.cnf"}},
		"another data folder":  {config + "datadir=/data/db\n", elsewhere, saved, []string{"/s/c.pem /s/k.pem " + elsewhere, admin, "/data/db/x.pem  " + elsewhere}},
		"not that data folder": {config + "datadir=/data/db\n", file, saved, []string{"/a/main.pem /a/main.key /etc/my.cnf", admin}},
		"saved but not used":   {config + "persisted-globals-load=OFF\n", file, saved, []string{"/a/main.pem /a/main.key /etc/my.cnf", admin}},
		"certificate alone":    {config, file, one("ssl_cert", "/s/c.pem"), []string{"/s/c.pem /a/main.key " + file, admin}},
		"key alone":            {config, file, one("ssl_key", "k.pem"), []string{"/a/main.pem /var/lib/mysql/k.pem /etc/my.cnf", admin}},
		"saved as none":        {config, file, one("admin_ssl_cert", ""), []string{"/a/main.pem /a/main.key /etc/my.cnf"}},
		"damaged":              {config, file, saved[:80], []string{"/a/main.pem /a/main.key /etc/my.cnf", admin}},
	} {
		root := t.TempDir()
		if test.config != "" {
			write(t, root, "/etc/my.cnf", []byte(test.config))
		}
		if test.saved != "" {
			write(t, root, test.file, []byte(test.saved))
		}
		got := []string{}
		for _, use := range ReadServices(root) {
			got = append(got, use.Certificate+" "+use.Key+" "+use.Config)
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}
