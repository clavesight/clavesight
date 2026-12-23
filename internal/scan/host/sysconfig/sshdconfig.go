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
	"os"
	"path/filepath"
	"regexp"
	"strings"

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
}

// maxIncludes stops files that include each other.
const maxIncludes = 16

// ReadSSHDConfig reads the sshd_config at path. It returns nil if there is
// no such file.
func ReadSSHDConfig(root, path string) *SSHDConfig {
	config := &SSHDConfig{Path: path, Files: []string{}}
	err := config.read(root, path, 0)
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

// read reads one file, to its end or its first Match line. After a file that
// could not be read, settings not yet found stay unknown.
func (c *SSHDConfig) read(root, path string, depth int) error {
	data, err := regularfile.Read(filepath.Join(root, path))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) && c.Unreadable == "" {
			c.Unreadable = path
		}
		return err
	}
	c.Files = append(c.Files, path)

	for _, line := range strings.Split(string(data), "\n") {
		keyword, value := sshdLine(line)
		switch strings.ToLower(keyword) {
		case "match":
			return nil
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
				c.AuthorizedKeysFile = value
			}
		case "authorizedkeyscommand":
			if value != "" && c.AuthorizedKeysCommand == "" && c.Unreadable == "" {
				c.AuthorizedKeysCommand = value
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
				for _, pattern := range strings.Fields(value) {
					c.include(root, strings.Trim(pattern, `"`), depth)
				}
			}
		}
	}
	return nil
}

// include reads the files an Include line names, in name order.
func (c *SSHDConfig) include(root, pattern string, depth int) {
	// Windows' own sshd_config writes its folder this way.
	folder := filepath.Dir(c.Path)
	pattern = strings.Replace(pattern, "__PROGRAMDATA__", filepath.Dir(folder), 1)
	if !filepath.IsAbs(pattern) && !strings.HasPrefix(pattern, "/") {
		pattern = filepath.Join(folder, pattern)
	}

	// A folder that cannot be listed would otherwise look empty.
	parent := filepath.Dir(pattern)
	if _, err := os.ReadDir(filepath.Join(root, parent)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		if c.Unreadable == "" {
			c.Unreadable = parent
		}
		return
	}
	matches, err := filepath.Glob(filepath.Join(root, pattern))
	if err != nil {
		return
	}
	for _, match := range matches {
		path := match
		if root != "" && root != "/" {
			path = "/" + strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(match, filepath.Clean(root))), "/")
		}
		c.read(root, path, depth+1)
	}
}

// sshdLine splits a line, "Keyword value" or "Keyword=value", leaving out
// comments and quotes.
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
	for _, comment := range []string{" #", "\t#"} {
		value, _, _ = strings.Cut(value, comment)
	}
	value = strings.TrimSpace(value)
	if !strings.EqualFold(keyword, "include") {
		value = strings.Trim(value, `"`)
	}
	return keyword, value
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
	file := filepath.Join(root, path)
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
