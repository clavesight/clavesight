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
