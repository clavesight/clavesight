package sysconfig

// This file reads the OpenSSH client's settings, ssh_config, for the one
// setting that decides whether the client can use post-quantum key
// exchange: KexAlgorithms. The client's rules differ from the server's:
//
//   - for each setting, the FIRST value found wins, as for sshd;
//   - the file is made of blocks. A "Host" or "Match" line starts a block
//     whose settings apply only to the connections it names, so only
//     settings outside any block, and inside blocks that name every
//     connection ("Host *", "Match all", "Match final all"), are the
//     client's answer for every connection;
//   - settings in the other blocks are kept apart (SSHClientHostSetting),
//     because they change the answer for some hosts only;
//   - Ciphers and MACs are read too, for every connection only: unlike
//     KexAlgorithms, their per-host values are not kept;
//   - "Include" lines are read where they stand, and a block continues
//     into the file it includes. (RHEL puts the crypto policy in
//     ssh_config.d/50-redhat.conf this way, under "Match final all".)
//
// Users' own ~/.ssh/config files are not read: they are not the
// administrator's to control, and can change at any time. For the same
// reason an "Include ~/..." line is not followed, and is listed. A "Match"
// line is judged by its words alone (namesEveryConnection): "Match exec"
// would mean running a command, which a scan never does.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// SSHClientHostSetting is a KexAlgorithms line inside a block that names
// only some connections ("Host *.example.com", "Match user backup").
type SSHClientHostSetting struct {
	Condition string // the Host or Match line, as written
	Value     string
	File      string
}

// SSHClientConfig is one OpenSSH client configuration file and the files it
// includes.
type SSHClientConfig struct {
	Path  string
	Files []string // every file read, the main one first

	// KexAlgorithms is the value for every connection as written ("" if
	// not set, so the client's default applies), and KexFile its file.
	KexAlgorithms string
	KexFile       string

	// Ciphers and MACs are the values for every connection as written (""
	// if not set), and CiphersFile and MACsFile their files.
	Ciphers     string
	CiphersFile string
	MACs        string
	MACsFile    string

	// HostSettings are KexAlgorithms lines in blocks for some connections.
	HostSettings []SSHClientHostSetting

	// UserIncludes are Include lines naming a user's own files ("~/.ssh/..."),
	// which are not read.
	UserIncludes []string

	// Unreadable names a file that could not be read before KexAlgorithms
	// was found, so the setting is not known.
	Unreadable string
}

// ReadSSHClientConfig reads the ssh_config at path. It returns nil if there
// is no such file.
func ReadSSHClientConfig(root, path string) *SSHClientConfig {
	config := &SSHClientConfig{Path: path, Files: []string{}}
	err := config.read(root, path, "*", 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if config.KexAlgorithms != "" {
		config.Unreadable = ""
	}
	return config
}

// read reads one file. block is the Host or Match line in force where the
// file starts ("*" outside any block). A block started in the file ends
// with it.
func (c *SSHClientConfig) read(root, path, block string, depth int) error {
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
		case "host":
			block = "Host " + value
		case "match":
			block = "Match " + value
		case "kexalgorithms":
			if value == "" {
				continue
			}
			if namesEveryConnection(block) {
				if c.KexAlgorithms == "" && c.Unreadable == "" {
					c.KexAlgorithms, c.KexFile = value, path
				}
			} else {
				c.HostSettings = append(c.HostSettings, SSHClientHostSetting{Condition: block, Value: value, File: path})
			}
		case "ciphers":
			if value != "" && namesEveryConnection(block) && c.Ciphers == "" && c.Unreadable == "" {
				c.Ciphers, c.CiphersFile = value, path
			}
		case "macs":
			if value != "" && namesEveryConnection(block) && c.MACs == "" && c.Unreadable == "" {
				c.MACs, c.MACsFile = value, path
			}
		case "include":
			if depth < maxIncludes {
				for _, pattern := range strings.Fields(value) {
					pattern = strings.Trim(pattern, `"`)
					if strings.HasPrefix(pattern, "~") {
						// A user's home folder: their files are not read.
						c.UserIncludes = append(c.UserIncludes, pattern)
						continue
					}
					c.include(root, pattern, block, depth)
				}
			}
		}
	}
	return nil
}

// namesEveryConnection says whether a block applies to every connection:
// no block at all, a "Host" line with a "*" pattern (and no "!" exclusion),
// or a "Match" line whose every condition is true for every connection:
// "all", "final", "canonical", and "host", "originalhost", "user" or
// "localuser" with the pattern "*". Anything else is for some connections
// only. "Match exec" would need the command to be run, which a scan never
// does, so it is always "some connections".
func namesEveryConnection(block string) bool {
	words := strings.Fields(strings.ToLower(block))
	if len(words) == 0 || block == "*" {
		return true
	}
	switch words[0] {
	case "host":
		everything := false
		for _, pattern := range words[1:] {
			if strings.HasPrefix(pattern, "!") {
				return false
			}
			everything = everything || pattern == "*"
		}
		return everything
	case "match":
		words = words[1:]
		for len(words) > 0 {
			switch words[0] {
			case "all", "final", "canonical":
				words = words[1:]
			case "host", "originalhost", "user", "localuser":
				if len(words) < 2 || words[1] != "*" {
					return false
				}
				words = words[2:]
			default:
				return false
			}
		}
		return true
	}
	return false
}

// include reads the files an Include line names, in name order. A name that
// is not complete is under the folder of the file that holds the line.
func (c *SSHClientConfig) include(root, pattern, block string, depth int) {
	// Windows' own ssh_config writes its folder this way.
	pattern = strings.Replace(pattern, "__PROGRAMDATA__", filepath.Dir(filepath.Dir(c.Path)), 1)
	if !filepath.IsAbs(pattern) && !strings.HasPrefix(pattern, "/") {
		pattern = filepath.Join(filepath.Dir(c.Path), pattern)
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
		c.read(root, path, block, depth+1)
	}
}
