// Package policyfiles reads the files of Red Hat's system-wide crypto policy, for
// the crypto policy's collector and for the OpenSSH server, which RHEL 8 gives its
// part of the policy on the command line. Everything here is reading plain text
// files; nothing is run and nothing is changed.
//
// Functions take root, the folder the system's files are under: "/" for
// this machine, or a folder of sample files in the tests.
package policyfiles

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/cryptopolicyreport"
	"github.com/clavesight/clavesight/internal/scan/host/kerberosconf"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// Policy is Red Hat's system-wide crypto policy (RHEL 8 and later,
// Fedora, and their relatives), as set with update-crypto-policies. One
// policy controls OpenSSL, GnuTLS, NSS, OpenSSH, Kerberos, libssh and Java
// at once; the files under /etc/crypto-policies/back-ends hold the exact
// settings each of them is given.
type Policy struct {
	// Name is the whole policy as set, for example "DEFAULT:PQ": a base
	// policy (Base, "DEFAULT") and optional sub-policies (SubPolicies,
	// "PQ") that change it.
	Name        string
	Base        string
	SubPolicies []string

	// What OpenSSL is given (opensslcnf.config), in OpenSSL's names:
	// the lowest and highest TLS versions ("TLSv1.2"), the key exchange
	// groups and the signature algorithms. A list is empty when the file
	// does not set it (OpenSSL's own default then applies), which
	// TLSGroupsSet and TLSSignaturesSet tell apart from an empty setting.
	TLSMinProtocol      string
	TLSMaxProtocol      string
	TLSGroups           []string
	TLSGroupsSet        bool
	TLSSignatures       []string
	TLSSignaturesSet    bool
	OpenSSLSettingsFile string

	// What the OpenSSH server is given (opensshserver.config): key
	// exchange and host key algorithms, in OpenSSH's names.
	SSHServerKeyExchange []string
	SSHServerHostKeys    []string

	// SSHServerPubkey and SSHServerCASignature are PubkeyAcceptedAlgorithms and
	// CASignatureAlgorithms as written, or "".
	SSHServerPubkey, SSHServerCASignature string

	SSHServerCiphers []string
	SSHServerMACs    []string
	SSHSettingsFile  string
	// What the other libraries are given, each in its own names:
	// GnuTLS's key exchange groups ("GROUP-X25519-MLKEM768", from
	// gnutls.config); the groups NSS allows (from its allow= list, which
	// also holds other algorithms); libssh's key exchanges and the OpenSSH
	// client's (libssh.config, openssh.config). The Set flags tell a list
	// that is not in the file (the library's own default applies) from an
	// empty one.
	GnuTLSGroups          []string
	GnuTLSGroupsSet       bool
	GnuTLSSettingsFile    string
	NSSAllowed            []string
	NSSAllowedSet         bool // an "allow list": disallow=ALL, then allow=...
	NSSSettingsFile       string
	LibsshKeyExchange     []string
	LibsshKeyExchangeSet  bool
	LibsshSettingsFile    string
	SSHClientKeyExchange  []string
	SSHClientKexSet       bool
	SSHClientSettingsFile string

	// KerberosTypes are the encryption types Kerberos may use (permitted_enctypes in
	// krb5.config), in its own names. They are read only where Kerberos follows the
	// policy, which KerberosSet says.
	KerberosTypes        []string
	KerberosSet          bool
	KerberosSettingsFile string

	// SSHOnCommandLine: RHEL 8's form, which sshd is given on its command
	// line rather than through sshd_config.
	SSHOnCommandLine bool
}

// The files that hold what each program is given. (cryptopolicyreport.StateFile
// names the policy in force.)
const (
	OpenSSLFile     = "/etc/crypto-policies/back-ends/opensslcnf.config"
	SSHServerFile   = "/etc/crypto-policies/back-ends/opensshserver.config"
	sshServerFileV1 = "/etc/crypto-policies/back-ends/openssh-server.config" // an older name
	GnuTLSFile      = "/etc/crypto-policies/back-ends/gnutls.config"
	NSSFile         = "/etc/crypto-policies/back-ends/nss.config"
	LibsshFile      = "/etc/crypto-policies/back-ends/libssh.config"
	SSHClientFile   = "/etc/crypto-policies/back-ends/openssh.config"
	KerberosFile    = "/etc/crypto-policies/back-ends/krb5.config"
)

// Read reads the crypto policy. It returns nil (and no error)
// on a system without crypto policies. Back-end files that are missing
// leave their settings empty.
func Read(root string) (*Policy, error) {
	policy, err := ReadFrom(func(name string) string { return filepath.Join(root, name) })
	if policy != nil && policy.KerberosSet && kerberosconf.Permits(root) != kerberosLink {
		// A file before the link in the folder has its own list.
		policy.KerberosTypes, policy.KerberosSet, policy.KerberosSettingsFile = []string{}, false, ""
	}
	return policy, err
}

// ReadFrom is Read for files that are found by locate, which gives where on this
// machine to read a file: a container's links have to be followed inside it.
func ReadFrom(locate func(name string) string) (*Policy, error) {
	state, err := regularfile.Read(locate(cryptopolicyreport.StateFile))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	policy := &Policy{Name: strings.TrimSpace(string(state)), TLSGroups: []string{}, TLSSignatures: []string{},
		SSHServerKeyExchange: []string{}, SSHServerHostKeys: []string{}}
	parts := strings.Split(policy.Name, ":")
	policy.Base, policy.SubPolicies = parts[0], parts[1:]

	if data, err := regularfile.Read(locate(OpenSSLFile)); err == nil {
		policy.OpenSSLSettingsFile = OpenSSLFile
		settings := keyValues(string(data), "=")
		policy.TLSMinProtocol = settings["TLS.MinProtocol"]
		if policy.TLSMinProtocol == "" {
			policy.TLSMinProtocol = settings["MinProtocol"] // older crypto-policies wrote it without "TLS."
		}
		policy.TLSMaxProtocol = settings["TLS.MaxProtocol"]
		if policy.TLSMaxProtocol == "" {
			policy.TLSMaxProtocol = settings["MaxProtocol"]
		}
		groups, groupsSet := settings["Groups"]
		policy.TLSGroups, policy.TLSGroupsSet = OpenSSLList(groups), groupsSet
		signatures, signaturesSet := settings["SignatureAlgorithms"]
		policy.TLSSignatures, policy.TLSSignaturesSet = OpenSSLList(signatures), signaturesSet
	}

	for _, file := range []string{SSHServerFile, sshServerFileV1} {
		data, err := regularfile.Read(locate(file))
		if err != nil {
			continue
		}
		policy.SSHSettingsFile = file
		policy.SSHOnCommandLine = strings.Contains(string(data), "CRYPTO_POLICY=")
		settings := sshServerSettings(string(data))
		policy.SSHServerKeyExchange = commaList(settings["KexAlgorithms"])
		policy.SSHServerHostKeys = commaList(settings["HostKeyAlgorithms"])
		policy.SSHServerPubkey, policy.SSHServerCASignature = settings["PubkeyAcceptedAlgorithms"], settings["CASignatureAlgorithms"]
		if policy.SSHServerPubkey == "" {
			policy.SSHServerPubkey = settings["PubkeyAcceptedKeyTypes"] // its name before OpenSSH 8.5
		}
		policy.SSHServerCiphers = commaList(settings["Ciphers"])
		policy.SSHServerMACs = commaList(settings["MACs"])
		break
	}
	readOtherBackEnds(locate, policy)
	readKerberos(locate, policy)
	return policy, nil
}

// readOtherBackEnds reads the files for GnuTLS, NSS, libssh and the OpenSSH
// client. Files that are missing leave their settings empty.
func readOtherBackEnds(locate func(name string) string, policy *Policy) {
	policy.GnuTLSGroups, policy.NSSAllowed, policy.LibsshKeyExchange, policy.SSHClientKeyExchange =
		[]string{}, []string{}, []string{}, []string{}

	// GnuTLS repeats a line for each value:
	//   tls-enabled-group = GROUP-X25519-MLKEM768
	if data, err := regularfile.Read(locate(GnuTLSFile)); err == nil {
		policy.GnuTLSSettingsFile = GnuTLSFile
		for _, line := range strings.Split(string(data), "\n") {
			key, value, found := strings.Cut(strings.TrimSpace(line), "=")
			if found && strings.TrimSpace(key) == "tls-enabled-group" {
				policy.GnuTLSGroupsSet = true
				policy.GnuTLSGroups = append(policy.GnuTLSGroups, strings.TrimSpace(value))
			}
		}
	}

	// NSS has one long line:
	//   config="disallow=ALL allow=HMAC-SHA256:mlkem768x25519:SECP256R1:..."
	// "disallow=ALL" first makes the allow list the whole answer.
	if data, err := regularfile.Read(locate(NSSFile)); err == nil {
		policy.NSSSettingsFile = NSSFile
		for _, line := range strings.Split(string(data), "\n") {
			_, config, found := strings.Cut(line, "config=")
			if !found {
				continue
			}
			words := strings.Fields(strings.Trim(strings.TrimSpace(config), `"'`))
			policy.NSSAllowedSet = len(words) > 0 && words[0] == "disallow=ALL"
			for _, word := range words {
				if list, isAllow := strings.CutPrefix(word, "allow="); isAllow {
					policy.NSSAllowed = append(policy.NSSAllowed, strings.Split(list, ":")...)
				}
			}
		}
	}

	if data, err := regularfile.Read(locate(LibsshFile)); err == nil {
		policy.LibsshSettingsFile = LibsshFile
		kex, set := keyValues(string(data), " ")["KexAlgorithms"]
		policy.LibsshKeyExchange, policy.LibsshKeyExchangeSet = commaList(kex), set
	}
	if data, err := regularfile.Read(locate(SSHClientFile)); err == nil {
		policy.SSHClientSettingsFile = SSHClientFile
		kex, set := keyValues(string(data), " ")["KexAlgorithms"]
		policy.SSHClientKeyExchange, policy.SSHClientKexSet = commaList(kex), set
	}
}

// Kerberos has the policy through a link in the folder that its own settings bring in.
// Its package makes the link, and an administrator who removes it opts out.
const (
	kerberosSettings = "/etc/krb5.conf"
	kerberosFolder   = "/etc/krb5.conf.d"
	kerberosLink     = kerberosFolder + "/crypto-policies"
	// KerberosLink is where Kerberos finds what the policy gives it.
	KerberosLink = kerberosLink
)

// readKerberos reads what Kerberos may use, if it follows the policy:
//
//	[libdefaults]
//	permitted_enctypes = aes256-cts-hmac-sha384-192 aes128-cts-hmac-sha256-128
//
// The first value that Kerberos finds is the one it uses, so a krb5.conf that sets its own
// before the line that brings the folder in does not follow the policy. Another file in the
// folder could do the same, which only Read looks for: not in images and containers.
func readKerberos(locate func(name string) string, policy *Policy) {
	policy.KerberosTypes = []string{}
	settings, err := regularfile.Read(locate(kerberosSettings))
	if err != nil || !bringsIn(string(settings), kerberosFolder) {
		return
	}
	data, err := regularfile.Read(locate(kerberosLink))
	if err != nil {
		return
	}
	policy.KerberosSettingsFile = KerberosFile
	types, set := keyValues(string(data), "=")["permitted_enctypes"]
	policy.KerberosSet = set
	// Spaces or commas are between them.
	policy.KerberosTypes = strings.FieldsFunc(types, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
}

// bringsIn says whether a krb5.conf brings a folder in before any permitted_enctypes of
// its own. Kerberos knows the word only at the very start of a line.
func bringsIn(text, folder string) bool {
	for _, line := range strings.Split(text, "\n") {
		words := strings.Fields(line)
		if len(words) == 2 && strings.HasPrefix(line, "includedir") && words[0] == "includedir" && strings.TrimRight(words[1], "/") == folder {
			return true
		}
		if key, _, found := strings.Cut(line, "="); found && strings.TrimSpace(key) == "permitted_enctypes" {
			return false
		}
	}
	return false
}

// sshServerSettings reads the OpenSSH server's file, which comes in two
// forms. RHEL 9 and later write sshd configuration lines:
//
//	KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256
//
// RHEL 8 writes one line of sshd command-line options, which its sshd
// service adds to the command line:
//
//	CRYPTO_POLICY='-oKexAlgorithms=curve25519-sha256,... -oHostKeyAlgorithms=...'
func sshServerSettings(text string) map[string]string {
	settings := keyValues(text, " ")
	for _, line := range strings.Split(text, "\n") {
		value, found := strings.CutPrefix(strings.TrimSpace(line), "CRYPTO_POLICY=")
		if !found {
			continue
		}
		for _, option := range strings.Fields(strings.Trim(value, "'\"")) {
			key, value, found := strings.Cut(strings.TrimPrefix(option, "-o"), "=")
			if found {
				settings[key] = value
			}
		}
	}
	return settings
}

// OpenSSLList splits an OpenSSL list such as a Groups setting:
//
//	*?X25519MLKEM768:?x25519_mlkem768/*X25519:secp256r1
//
// Items are separated by ":" (and "/" between preference groups in
// OpenSSL 3.5); "*" in front means "send a key for this group straight
// away" and "?" means "ignore it if not supported", and both are removed
// here. Repeats are left out.
func OpenSSLList(value string) []string {
	items := []string{}
	seen := map[string]bool{}
	for _, item := range strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == '/' }) {
		item = strings.TrimLeft(strings.TrimSpace(item), "*?")
		if item != "" && !seen[item] {
			seen[item] = true
			items = append(items, item)
		}
	}
	return items
}

// keyValues reads "key = value" (separator "=") or "Key value" (separator
// " ") lines. Comments (#) and blank lines are skipped. A key given twice
// keeps its last value, as the programs reading these files do.
func keyValues(text, separator string) map[string]string {
	values := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, separator)
		if !found {
			continue
		}
		values[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	return values
}

// commaList splits an OpenSSH list such as "curve25519-sha256,ecdh-sha2-nistp256".
func commaList(value string) []string {
	items := []string{}
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}
