package servicesettings

// MariaDB and MySQL, which share their configuration. MySQL 8 and 9 have key exchange
// groups built in that rule ML-KEM out. The names that start "mysqlx_" and "admin_" are
// for MySQL's two other ports.
//
// Tried 2026-12-24 with the official images: 8.4.13, 9.1, 9.5 and 9.7.4 accept P-256
// and P-384 only and have no setting for it. 26.7 and 26.10 accept X25519MLKEM768 and
// have "tls_kex" (no value: OpenSSL's own list). With a name in it that MySQL does not
// know (see mysqlNames), MySQL starts without TLS.
//
// "force_pqc" makes it refuse whatever is not post-quantum, and TLS 1.2 with it. Tried
// 2026-12-25 with 26.7:
//
//   - with one classical name in the port's list, the port has no TLS at all;
//   - if the port's versions leave TLS 1.3 out, MySQL ignores it;
//   - it is for the main port and the X Protocol's, unless "mysqlx_force_pqc" is set, to
//     on or to off.
//     The port for administration has "admin_force_pqc", once it has a certificate of its
//     own, and a replica "replication_force_pqc": with a classical name in its list, the
//     replica cannot connect.
//
// "replication_tls_kex" is what a replica offers to the server it copies from. Tried
// 2026-12-25 with 26.10: with "X25519" it offers that alone, and with no value every
// ML-KEM group, whatever "tls_kex" says.
//
// The members of a replication group talk to each other over XCom or over MySQL's own
// connections (what counts when is in the collector). With a name in the group's list that
// MySQL does not know, a server cannot join, whatever good names are beside it (tried
// 2026-12-25 with 26.7). XCom has a list of its own, tried
// 2026-12-25 with 8.4, 9.7, 26.7 and 26.10: X25519, P-256, X448, P-521 and P-384, and no
// setting changes it. MySQL's own connections offer "group_replication_tls_kex" (26.7 on;
// no value: every ML-KEM group), and so does a new member that fetches the data.

import (
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/subject/cipherlists"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

var mySQL = service{
	names:   []string{servicereport.MariaDB, servicereport.MySQL},
	ciphers: listIn("ssl_cipher", "admin_ssl_cipher"),
	builtIn: map[string]string{servicereport.MySQLGroups: "", servicereport.MySQLXComGroups: "group replication over XCom"},
	remark:  mysqlRemark,
	restriction: func(s servicereport.Setting, all []servicereport.Setting) (why, fix string) {
		defer func() {
			if why != "" && path.Base(s.File) == servicereport.MySQLSavedFile {
				fix = "it was saved with `SET PERSIST`: run the SQL command `RESET PERSIST " + s.Name + "`, then restart MySQL"
			}
		}()
		switch s.Name {
		case servicereport.MySQLGroups:
			return "has classical groups only, and MySQL 8 and 9 have no setting for them", "upgrade to MySQL 26.7 or later"
		case servicereport.MySQLXComGroups:
			fix = "move the group to MySQL's own connections (`group_replication_communication_stack = MYSQL`)"
			if major := vercmp.Major(s.Version); major == 8 || major == 9 {
				fix = "upgrade to MySQL 26.7 or later, and then " + fix
			}
			return "has classical groups only, and no setting changes them", fix
		case "tls_kex", "mysqlx_tls_kex", "admin_tls_kex", "replication_tls_kex", "group_replication_tls_kex":
			if why, fix = mysqlNoTLS(s, all); why != "" {
				return why, fix
			}
			if s.Value != "" && !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, "remove the line, or add `X25519MLKEM768` to it"
			}
		case "mysqlx_force_pqc":
			// The X Protocol takes the main port's list if it has none of its own.
			_, own := mysqlValue(s, all, "mysqlx_tls_kex")
			list, _ := mysqlValue(s, all, "tls_kex")
			if classical := mysqlClassical(list); classical != "" && !own && mysqlForced(s, all, s.Name) {
				return "leaves port 33060 (the X Protocol) with no TLS at all, as `tls_kex` names a classical group (`" + classical + "`)",
					"set `mysqlx_tls_kex = X25519MLKEM768`"
			}
		case "tls_version", "admin_tls_version", "group_replication_recovery_tls_version":
			if !namesTLS13(s.Value) {
				return noTLS13, "add `TLSv1.3` to it, or remove the line"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		switch s.Name {
		case "tls_version", "admin_tls_version", "group_replication_recovery_tls_version":
			return strings.Split(s.Value, ",")
		}
		return nil
	},
}

// mysqlNames are the key exchange groups that MySQL 26 knows, and whether each is
// post-quantum. It takes no other spelling: "x25519" and "P-256" are unknown to it, and so
// are "SecP256r1MLKEM768" and "MLKEM1024" (tried with 26.7 and 26.10).
var mysqlNames = map[string]bool{"X25519MLKEM768": true, "MLKEM768": true, "MLKEM512": true,
	"X25519": false, "secp256r1": false, "secp384r1": false, "secp521r1": false}

// mysqlForcedBy has the switch that allows post-quantum key exchange only, by the list of
// groups that it is about: "" for a list that has none.
var mysqlForcedBy = map[string]string{"tls_kex": "force_pqc", "mysqlx_tls_kex": "mysqlx_force_pqc",
	"admin_tls_kex": "admin_force_pqc", "replication_tls_kex": "replication_force_pqc", "group_replication_tls_kex": ""}

// mysqlVersions has the list of versions that a switch in mysqlForcedBy depends on. A
// replica has none: its versions are set with SQL, for each server it copies from.
var mysqlVersions = map[string]string{"force_pqc": "tls_version", "mysqlx_force_pqc": "tls_version", "admin_force_pqc": "admin_tls_version"}

// mysqlValue is the value of another setting of the same MySQL as s.
func mysqlValue(s servicereport.Setting, all []servicereport.Setting, name string) (value string, set bool) {
	for _, other := range all {
		if other.Service == s.Service && other.Name == name {
			return other.Value, true
		}
	}
	return "", false
}

// mysqlForced says whether a switch is on and has an effect.
func mysqlForced(s servicereport.Setting, all []servicereport.Setting, name string) bool {
	value, set := mysqlValue(s, all, name)
	return set && mysqlOn(value) && mysqlTLS13(s, all, name)
}

// mysqlOn says whether a switch is on. One with no value is.
func mysqlOn(value string) bool { return value == "" || IsOn(value) }

// mysqlTLS13 says whether the versions leave TLS 1.3 on for what a switch is about.
func mysqlTLS13(s servicereport.Setting, all []servicereport.Setting, name string) bool {
	value, set := mysqlValue(s, all, mysqlVersions[name])
	return !set || namesTLS13(value)
}

// namesTLS13 says whether MySQL's list of versions has TLS 1.3.
func namesTLS13(value string) bool {
	return slices.ContainsFunc(strings.Split(value, ","), func(v string) bool { return strings.EqualFold(strings.TrimSpace(v), "TLSv1.3") })
}

// mysqlClassical is the first classical group that a list names, "" if there is none.
func mysqlClassical(list string) string {
	for _, name := range strings.Split(list, ":") {
		name = strings.TrimSpace(name)
		if postQuantum, known := mysqlNames[name]; known && !postQuantum {
			return name
		}
	}
	return ""
}

// mysqlNoTLS says why a list of groups leaves MySQL with no TLS, whatever good names it
// has too.
func mysqlNoTLS(s servicereport.Setting, all []servicereport.Setting) (why, fix string) {
	force, listed := mysqlForcedBy[s.Name]
	if s.Service != servicereport.MySQL || s.Value == "" || !listed {
		return "", ""
	}
	result := "leaves MySQL with no TLS at all"
	switch s.Name {
	case "replication_tls_kex":
		result = "keeps the replica from connecting"
	case "group_replication_tls_kex":
		result = "keeps the server from joining its group"
	case "mysqlx_tls_kex":
		result = "leaves port 33060 (the X Protocol) with no TLS at all"
	case "admin_tls_kex":
		result = "leaves the port for administration with no TLS at all"
	}
	for _, name := range strings.Split(s.Value, ":") {
		name = strings.TrimSpace(name)
		// A later release may know more names.
		if _, known := mysqlNames[name]; !known && name != "" && vercmp.Before(s.Version, 27) {
			return result + ", as MySQL does not know the name `" + name + "`",
				"remove the line, or use only the names `X25519MLKEM768`, `MLKEM768`, `X25519`, `secp256r1`, `secp384r1` and `secp521r1`, spelt like that"
		}
	}
	// The X Protocol does as the main port does, unless its own switch is set, to on or off.
	if _, set := mysqlValue(s, all, force); !set && force == "mysqlx_force_pqc" {
		force = "force_pqc"
	}
	if classical := mysqlClassical(s.Value); classical != "" && mysqlForced(s, all, force) {
		return result + ", as it names a classical group (`" + classical + "`) and `" + force + "` allows none", "set it to `X25519MLKEM768` alone"
	}
	return "", ""
}

// mysqlRemark is the remark for MySQL's settings.
func mysqlRemark(s servicereport.Setting, all []servicereport.Setting) (text string, only bool) {
	if _, isList := mysqlForcedBy[s.Name]; isList {
		return mysqlOnlyMLKEM(s, all)
	}
	return mysqlForcing(s, all)
}

// mysqlBeside has the versions and the cipher suites that go with each list of groups. (Not
// known: the versions for a replica, and the suites where there is no name here.)
var mysqlBeside = map[string]struct{ versions, suites string }{"tls_kex": {"tls_version", "ssl_cipher"},
	"mysqlx_tls_kex": {"tls_version", ""}, "admin_tls_kex": {"admin_tls_version", "admin_ssl_cipher"},
	"group_replication_tls_kex": {"group_replication_recovery_tls_version", ""}}

// mysqlOnlyMLKEM is onlyMLKEM for MySQL, whose settings go together by their names. Tried
// 2026-12-25 with 26.7 and X25519MLKEM768 alone, "force_pqc" being off: TLS 1.2 is accepted
// with DHE, but not with "tls_version = TLSv1.3" or with ECDHE suites alone.
func mysqlOnlyMLKEM(s servicereport.Setting, all []servicereport.Setting) (text string, only bool) {
	for _, name := range strings.Split(s.Value, ":") {
		if !mysqlNames[strings.TrimSpace(name)] {
			return "", false // a classical one, none, or one that only a later MySQL may know
		}
	}
	force, beside := mysqlForcedBy[s.Name], mysqlBeside[s.Name]
	if _, set := mysqlValue(s, all, force); !set && force == "mysqlx_force_pqc" {
		force = "force_pqc"
	}
	versions, _ := mysqlValue(s, all, beside.versions)
	suites, _ := mysqlValue(s, all, beside.suites)
	if mysqlForced(s, all, force) || strings.EqualFold(strings.TrimSpace(versions), "TLSv1.3") || cipherlists.NeedGroup(suites) {
		return onlyPostQuantum, true
	}
	return onlyInTLS13, false
}

// mysqlForcing says what a switch in mysqlForcedBy does.
func mysqlForcing(s servicereport.Setting, all []servicereport.Setting) (text string, only bool) {
	_, ownX := mysqlValue(s, all, "mysqlx_force_pqc")
	list := s // the list of groups that the switch is about
	list.Name = strings.Replace(s.Name, "force_pqc", "tls_kex", 1)
	list.Value, _ = mysqlValue(s, all, list.Name)
	noTLS, _ := mysqlNoTLS(list, all)
	switch {
	case !slices.Contains(slices.Collect(maps.Values(mysqlForcedBy)), s.Name):
		return "", false
	case !mysqlOn(s.Value):
		if mysqlForced(s, all, "force_pqc") && s.Name == "mysqlx_force_pqc" {
			return "lets port 33060 (the X Protocol) take classical key exchange, whatever `force_pqc` says", false
		}
		return "", false
	case !mysqlTLS13(s, all, s.Name):
		return "has no effect, as `" + mysqlVersions[s.Name] + "` leaves TLS 1.3 out", false
	case noTLS != "":
		return "has no connections to refuse: see `" + list.Name + "`", false
	case s.Name == "replication_force_pqc":
		return "allows post-quantum key exchange only, to the server that this one copies from", true
	case s.Name == "force_pqc" && ownX:
		return "refuses every TLS connection to the main port that is not post-quantum", true
	}
	return "refuses every TLS connection that is not post-quantum", true
}
