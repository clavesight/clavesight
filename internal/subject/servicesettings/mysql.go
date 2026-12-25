package servicesettings

// MariaDB and MySQL, which share their configuration. MySQL 8 and 9 have key exchange
// groups built in that rule ML-KEM out. The names that start "mysqlx_" and "admin_" are
// for MySQL's two other ports.
//
// Tried 2026-12-24 with the official images: 8.4.13, 9.1, 9.5 and 9.7.4 accept P-256
// and P-384 only and have no setting for it. 26.7 and 26.10 accept X25519MLKEM768 and
// have "tls_kex" (no value: OpenSSL's own list). With a name in it that MySQL does not
// know, such as "prime256v1" or "SecP256r1MLKEM768", MySQL starts without TLS.
//
// "replication_tls_kex" is what a replica offers to the server it copies from. Tried
// 2026-12-25 with 26.10: with "X25519" it offers that alone, and with no value every
// ML-KEM group, whatever "tls_kex" says.

import (
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var mySQL = service{
	names:   []string{servicereport.MariaDB, servicereport.MySQL},
	ciphers: listIn("ssl_cipher", "admin_ssl_cipher"),
	builtIn: map[string]string{servicereport.MySQLGroups: ""},
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		defer func() {
			if why != "" && path.Base(s.File) == servicereport.MySQLSavedFile {
				fix = "it was saved with `SET PERSIST`: run the SQL command `RESET PERSIST " + s.Name + "`, then restart MySQL"
			}
		}()
		switch s.Name {
		case servicereport.MySQLGroups:
			return "has classical groups only, and MySQL 8 and 9 have no setting for them", "upgrade to MySQL 26.7 or later"
		case "tls_kex", "mysqlx_tls_kex", "admin_tls_kex", "replication_tls_kex":
			if s.Value != "" && !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, "remove the line, or add `X25519MLKEM768` to it"
			}
		case "tls_version", "admin_tls_version":
			if !slices.ContainsFunc(strings.Split(s.Value, ","), func(v string) bool { return strings.EqualFold(strings.TrimSpace(v), "TLSv1.3") }) {
				return noTLS13, "add `TLSv1.3` to it, or remove the line"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if s.Name == "tls_version" || s.Name == "admin_tls_version" {
			return strings.Split(s.Value, ",")
		}
		return nil
	},
}
