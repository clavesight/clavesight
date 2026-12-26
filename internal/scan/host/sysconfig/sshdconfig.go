package sysconfig

// This file reads the OpenSSH server's settings, sshd_config, for the one
// setting that decides whether it can use post-quantum key exchange:
// KexAlgorithms, and for the host keys it will present (HostKey lines and the
// HostKeyAlgorithms setting). sshd's rules, followed here:
//
//   - for each setting, the FIRST value found wins;
//   - "Include" lines are read where they stand (a relative name is under
//     the main file's folder, and may hold wildcards);
//   - everything after a "Match" line applies only to some connections,
//     and KexAlgorithms is not allowed there.
//
// HostKey and HostCertificate lines add up (every one counts) and
// HostKeyAlgorithms is first-wins like the rest. So are Ciphers and MACs,
// which are also read (they do not matter for post-quantum readiness, but
// are part of what the server allows).
//
// So on RHEL 9 the crypto policy arrives through the includes
// (sshd_config.d/50-redhat.conf), and a file read before it overrides it.

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// SSHDConfig is one OpenSSH server's settings.
type SSHDConfig struct {
	Path  string
	Files []string // every file read, the main one first

	// KexAlgorithms is the value as written ("" if not set, so sshd's own
	// default applies), and KexFile the file it is in.
	KexAlgorithms string
	KexFile       string

	// HostKeyAlgorithms is the value as written ("" if not set), and
	// HostKeyAlgorithmsFile the file it is in.
	HostKeyAlgorithms     string
	HostKeyAlgorithmsFile string

	// Ciphers and MACs are the values as written ("" if not set), and
	// CiphersFile and MACsFile the files they are in.
	Ciphers     string
	CiphersFile string
	MACs        string
	MACsFile    string

	// Signatures are the other lists of signature algorithms, and what goes with them.
	Signatures SSHSignatures

	// PubkeyAuthentication is whether people may log in with keys, as written
	// ("" if not set: yes), and PubkeyAuthenticationFile the file it is in.
	// PubkeyAuthenticationForSome is true if a Match block says yes, or includes
	// a file that may, so that some can although the value is "no".
	PubkeyAuthentication        string
	PubkeyAuthenticationFile    string
	PubkeyAuthenticationForSome bool

	// AuthenticationMethods is the same for how people must prove who they are
	// ("" if not set: any way). AuthenticationMethodsForSome is true if a Match
	// block has a list that a login key can be part of, or may.
	AuthenticationMethods        string
	AuthenticationMethodsFile    string
	AuthenticationMethodsForSome bool

	// Ports are those that Port and ListenAddress lines name, in order.
	Ports []int

	// TrustedUserCAKeys is the file of certificate authority keys whose
	// user certificates sshd accepts ("" if not set).
	TrustedUserCAKeys string

	// AuthorizedKeysFile is the list of each user's files of keys that
	// may log in, as written ("" if not set: sshd's default,
	// ".ssh/authorized_keys .ssh/authorized_keys2"). AuthorizedKeysCommand
	// is a program sshd asks for more keys ("" or "none" if not set).
	AuthorizedKeysFile    string
	AuthorizedKeysCommand string

	// HostKeys are the files named by HostKey lines, in order. Empty means
	// none were named, so sshd looks for its default files.
	HostKeys []string

	// HostCertificates are the files named by HostCertificate lines (OpenSSH
	// certificates for the host keys), in order.
	HostCertificates []string

	// Unreadable names a file that could not be read before KexAlgorithms
	// was found, so the setting is not known. (RHEL lets only root read
	// sshd_config.) HostKeysUnreadable is the same for the host key
	// settings, which need the whole configuration.
	Unreadable         string
	HostKeysUnreadable string

	folder string // where names that are not full start from
}

// maxIncludes stops files that include each other.
const maxIncludes = 16

// ReadSSHDConfig reads the sshd_config at path. It returns nil if there is
// no such file.
func ReadSSHDConfig(root, path string) *SSHDConfig {
	return ReadNamedSSHDConfig(root, path, filepath.Dir(path), nil)
}

// ReadNamedSSHDConfig is the same for a file that sshd was told of with -f. folder is where
// sshd's own files are, in which it still looks for what the file includes. given are the
// lines that were given on its command line, which count before those of the file.
func ReadNamedSSHDConfig(root, path, folder string, given []string) *SSHDConfig {
	return readSSHDConfig(filesUnder(root), path, folder, given)
}

// SSHDCommandLine stands for the file of a setting that sshd was given when it was started.
const SSHDCommandLine = "the command line"

func readSSHDConfig(files sshFiles, path, folder string, given []string) *SSHDConfig {
	config := &SSHDConfig{Path: path, Files: []string{}, folder: folder}
	config.readLines(files, given, SSHDCommandLine, maxIncludes) // it can include nothing
	err := config.read(files, path, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	// read() records the first file it could not read in Unreadable and
	// does not accept settings after it. That matters for KexAlgorithms
	// only if it was not found before.
	config.HostKeysUnreadable = config.Unreadable
	if config.KexAlgorithms != "" {
		config.Unreadable = ""
	}
	return config
}

// addPort adds a port, unless it is there or is not a number.
func (c *SSHDConfig) addPort(text string) {
	if port, err := strconv.ParseUint(text, 10, 16); err == nil && port > 0 && !slices.Contains(c.Ports, int(port)) {
		c.Ports = append(c.Ports, int(port))
	}
}

// read reads one file. After its first Match line, only what Signatures says of
// that is read. After a file that
// could not be read, settings not yet found stay unknown.
func (c *SSHDConfig) read(files sshFiles, path string, depth int) error {
	data, err := regularfile.Read(files.locate(path))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) && c.Unreadable == "" {
			c.Unreadable = path
		}
		return err
	}
	c.Files = append(c.Files, path)
	c.readLines(files, strings.Split(string(data), "\n"), path, depth)
	return nil
}

// readLines takes in the lines of one file, or those of the command line.
func (c *SSHDConfig) readLines(files sshFiles, lines []string, path string, depth int) {
	matched := false
	for _, line := range lines {
		keyword, value := sshdLine(line)
		if matched {
			c.Signatures.afterMatch(keyword, value)
			switch strings.ToLower(keyword) {
			case "pubkeyauthentication":
				c.PubkeyAuthenticationForSome = c.PubkeyAuthenticationForSome || !strings.EqualFold(value, "no")
			case "authenticationmethods":
				c.AuthenticationMethodsForSome = c.AuthenticationMethodsForSome || opensshreport.MethodsTakeKeys(value)
			case "include":
				c.PubkeyAuthenticationForSome, c.AuthenticationMethodsForSome = true, true
			}
			continue
		}
		switch strings.ToLower(keyword) {
		case "match":
			matched = true
		// The second is a name from before OpenSSH had more kinds of key than DSA.
		// Releases still take it (tried with 10.2, 2026-12-25).
		case "pubkeyauthentication", "dsaauthentication":
			if value != "" && c.PubkeyAuthentication == "" && c.Unreadable == "" {
				c.PubkeyAuthentication, c.PubkeyAuthenticationFile = value, path
			}
		case "authenticationmethods":
			if value != "" && c.AuthenticationMethods == "" && c.Unreadable == "" {
				c.AuthenticationMethods, c.AuthenticationMethodsFile = value, path
			}
		case "kexalgorithms":
			if value != "" && c.KexAlgorithms == "" && c.Unreadable == "" {
				c.KexAlgorithms, c.KexFile = value, path
			}
		case "hostkeyalgorithms":
			if value != "" && c.HostKeyAlgorithms == "" && c.Unreadable == "" {
				c.HostKeyAlgorithms, c.HostKeyAlgorithmsFile = value, path
			}
		case "ciphers":
			if value != "" && c.Ciphers == "" && c.Unreadable == "" {
				c.Ciphers, c.CiphersFile = value, path
			}
		case "macs":
			if value != "" && c.MACs == "" && c.Unreadable == "" {
				c.MACs, c.MACsFile = value, path
			}
		case "trustedusercakeys":
			if value != "" && c.TrustedUserCAKeys == "" && c.Unreadable == "" {
				c.TrustedUserCAKeys = value
			}
		case "authorizedkeysfile":
			if value != "" && c.AuthorizedKeysFile == "" && c.Unreadable == "" {
				c.AuthorizedKeysFile = sshList(SSHWords(value))
			}
		case "authorizedkeyscommand":
			if value != "" && c.AuthorizedKeysCommand == "" && c.Unreadable == "" {
				c.AuthorizedKeysCommand = value
			}
		case "port":
			c.addPort(value)
		case "listenaddress":
			// "host", "host:port" or "[address]:port", and "rdomain" may follow.
			address, _, _ := strings.Cut(value, " ")
			if _, port, err := net.SplitHostPort(address); err == nil {
				c.addPort(port)
			}
		// "none" names no file (sshd leaves such a line out).
		case "hostkey":
			if value != "" && !strings.EqualFold(value, "none") {
				c.HostKeys = append(c.HostKeys, value)
			}
		case "hostcertificate":
			if value != "" && !strings.EqualFold(value, "none") {
				c.HostCertificates = append(c.HostCertificates, value)
			}
		case "include":
			if depth < maxIncludes {
				for _, pattern := range SSHWords(value) {
					c.include(files, pattern, depth)
				}
			}
		default:
			if name := signatureSetting(strings.ToLower(keyword)); name != "" && c.Unreadable == "" {
				c.Signatures.set(name, SSHList{Value: value, File: path})
			}
		}
	}
}

// include reads the files an Include line names, in name order.
func (c *SSHDConfig) include(files sshFiles, pattern string, depth int) {
	// Windows' own sshd_config writes its folder this way.
	folder := c.folder
	pattern = strings.Replace(pattern, "__PROGRAMDATA__", filepath.Dir(folder), 1)
	if !filepath.IsAbs(pattern) && !strings.HasPrefix(pattern, "/") {
		pattern = filepath.Join(folder, pattern)
	}

	matches, err := files.match(pattern)
	if err != nil {
		if c.Unreadable == "" {
			c.Unreadable = filepath.Dir(pattern)
		}
		return
	}
	for _, path := range matches {
		c.read(files, path, depth+1)
	}
}

// sshdLine splits a line, "Keyword value" or "Keyword=value", leaving out
// comments and quotes. The names of files are given as written, for SSHWords.
func sshdLine(line string) (keyword, value string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", ""
	}
	end := strings.IndexAny(line, " \t=")
	if end < 0 {
		return line, ""
	}
	keyword = line[:end]
	value = strings.TrimSpace(line[end:])
	value = strings.TrimSpace(strings.TrimPrefix(value, "="))
	if namesFiles(keyword) {
		return keyword, value
	}
	for _, comment := range []string{" #", "\t#"} {
		value, _, _ = strings.Cut(value, comment)
	}
	return keyword, strings.Trim(strings.TrimSpace(value), `"`)
}

// SSHCryptoPolicyOptOut says whether /etc/sysconfig/sshd switches off the
// crypto policy on RHEL 8, by setting CRYPTO_POLICY= itself.
func SSHCryptoPolicyOptOut(root string) bool {
	data, err := regularfile.Read(filepath.Join(root, "/etc/sysconfig/sshd"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "CRYPTO_POLICY=") {
			return true
		}
	}
	return false
}

// The server's own version text. The program also holds patterns for
// recognising old clients ("OpenSSH_7.4*"), which never have the "pN" of a
// portable release; Windows' build names itself differently.
var sshdVersionText = []*regexp.Regexp{
	regexp.MustCompile(`OpenSSH_for_Windows_(\d+\.\d+)`),
	regexp.MustCompile(`OpenSSH_(\d+\.\d+)p\d`),
}

// SSHDVersion reads the OpenSSH version out of the sshd program, without
// running it. It returns "" if the version cannot be found, and found is
// false if there is no such file.
// windowsBuild says it is Microsoft's build, which differs in what it has.
func SSHDVersion(root, path string) (version string, windowsBuild, found bool) {
	return SSHDVersionAt(filepath.Join(root, path))
}

// SSHDVersionAt is SSHDVersion for a file whose place on this machine is known.
func SSHDVersionAt(file string) (version string, windowsBuild, found bool) {
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() {
		return "", false, false
	}
	data, err := regularfile.Read(file)
	if err != nil {
		return "", false, true // installed, but not readable
	}
	for i, text := range sshdVersionText {
		if match := text.FindSubmatch(data); match != nil {
			return string(match[1]), i == 0, true // the first is Windows'
		}
	}
	return "", false, true
}
