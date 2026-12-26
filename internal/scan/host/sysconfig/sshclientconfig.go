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
//   - a "Match final" block is read last, in a second pass, wherever it
//     stands in the files. Its settings count only if nothing else sets
//     them: an administrator's "Host *" further down wins over the crypto
//     policy. "Match canonical" counts for some connections only, as there
//     is no second pass for it alone (tried with OpenSSH 10.0's "ssh -G");
//   - settings in the other blocks are kept apart (SSHClientHostSetting),
//     because they change the answer for some hosts only. One that comes
//     after the setting for every connection is never used, and left out;
//   - Ciphers and MACs are read too, for every connection only: unlike
//     KexAlgorithms, their per-host values are not kept;
//   - "Include" lines are read where they stand, and a block continues
//     into the file it includes: a "Host *" there is still only for the
//     connections of the block around the Include. (RHEL puts the crypto policy in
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

	// Signatures are the lists of signature algorithms.
	Signatures SSHSignatures

	// GlobalKnownHosts is the list of the machine's known hosts files, for every
	// connection, to be split by SSHWords; "" if not set, for the usual ones.
	GlobalKnownHosts string

	// SomeKnownHosts are such lists for some connections, which take the place of
	// the files above for those.
	SomeKnownHosts []string

	// HostSettings are KexAlgorithms lines in blocks for some connections.
	HostSettings []SSHClientHostSetting

	// UserIncludes are Include lines naming a user's own files ("~/.ssh/..."),
	// which are not read.
	UserIncludes []string

	// Unreadable names a file that could not be read before KexAlgorithms
	// was found, so the setting is not known.
	Unreadable string

	// final holds the settings of "Match final" blocks, which count only if
	// nothing outside them sets the same, and finalHosts those of them that
	// are for some connections.
	final      finalSettings
	finalHosts []SSHClientHostSetting
}

// finalSettings are the values of "Match final" blocks that apply to every
// connection, and the files they are in.
type finalSettings struct {
	kex, kexFile, ciphers, ciphersFile, macs, macsFile, knownHosts string
	signatures                                                     SSHSignatures
}

// sshBlock is the Host or Match line in force.
type sshBlock struct {
	condition string // as written, "" outside any block
	everyone  bool   // it applies to every connection
	final     bool   // it is read in the second pass
}

// inside gives the block that a Host or Match line starts, within the block
// that was in force where the file was included.
func (outer sshBlock) inside(line string) sshBlock {
	everyone, final := namesEveryConnection(line)
	block := sshBlock{condition: line, everyone: outer.everyone && everyone, final: outer.final || final}
	switch {
	case outer.everyone:
	case everyone:
		block.condition = outer.condition // it narrows nothing further
	default:
		block.condition = outer.condition + ", " + line
	}
	return block
}

// setFirst records a value unless an earlier one is there: the first wins.
func setFirst(value, file *string, newValue, path string) {
	if *value == "" {
		*value, *file = newValue, path
	}
}

// ReadSSHClientConfig reads the ssh_config at path. It returns nil if there
// is no such file.
func ReadSSHClientConfig(root, path string) *SSHClientConfig {
	return readSSHClientConfig(filesUnder(root), path)
}

func readSSHClientConfig(files sshFiles, path string) *SSHClientConfig {
	config := &SSHClientConfig{Path: path, Files: []string{}}
	err := config.read(files, path, sshBlock{everyone: true}, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	// The second pass. After a file that could not be read, it is not known
	// whether something there comes before these.
	if config.KexAlgorithms == "" {
		config.HostSettings = append(config.HostSettings, config.finalHosts...)
	}
	if config.Unreadable == "" {
		final := config.final
		setFirst(&config.KexAlgorithms, &config.KexFile, final.kex, final.kexFile)
		setFirst(&config.Ciphers, &config.CiphersFile, final.ciphers, final.ciphersFile)
		setFirst(&config.MACs, &config.MACsFile, final.macs, final.macsFile)
		setFirst(&config.GlobalKnownHosts, new(string), final.knownHosts, "")
		for name, list := range final.signatures {
			if list.ForSome && config.Signatures[name].Value == "" {
				config.Signatures.setForSome(name)
			}
			config.Signatures.set(name, list)
		}
	}
	if config.KexAlgorithms != "" {
		config.Unreadable = ""
	}
	return config
}

// read reads one file. outer is the block in force where the file is
// included. A block started in the file ends with it.
func (c *SSHClientConfig) read(files sshFiles, path string, outer sshBlock, depth int) error {
	data, err := regularfile.Read(files.locate(path))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) && c.Unreadable == "" {
			c.Unreadable = path
		}
		return err
	}
	c.Files = append(c.Files, path)

	block := outer
	for _, line := range strings.Split(string(data), "\n") {
		keyword, value := sshdLine(line)
		keyword = strings.ToLower(keyword)
		switch keyword {
		case "host":
			block = outer.inside("Host " + value)
		case "match":
			block = outer.inside("Match " + value)
		case "globalknownhostsfile":
			// The first word may be "none", for no file.
			names := sshList(SSHWords(value))
			switch {
			case names == "" || c.GlobalKnownHosts != "": // the first wins
			case !block.everyone:
				c.SomeKnownHosts = append(c.SomeKnownHosts, names)
			case c.Unreadable != "": // a file before it may have set this first
			case block.final:
				setFirst(&c.final.knownHosts, new(string), names, path)
			default:
				c.GlobalKnownHosts = names
			}
		case "kexalgorithms", "ciphers", "macs":
			if value != "" {
				c.set(keyword, value, path, block)
			}
		case "hostkeyalgorithms":
			c.setSignature(hostKeyList, SSHList{Value: value, File: path}, block)
		case "include":
			if depth < maxIncludes {
				for _, pattern := range SSHWords(value) {
					if strings.HasPrefix(pattern, "~") {
						// A user's home folder: their files are not read.
						c.UserIncludes = append(c.UserIncludes, pattern)
						continue
					}
					c.include(files, pattern, block, depth)
				}
			}
		default:
			if name := signatureSetting(keyword); name != "" {
				c.setSignature(name, SSHList{Value: value, File: path}, block)
			}
		}
	}
	return nil
}

// setSignature records a list of signature algorithms, by the block it is in.
// One for some connections does nothing after one for every connection.
func (c *SSHClientConfig) setSignature(name string, list SSHList, block sshBlock) {
	in := &c.Signatures
	if block.final {
		in = &c.final.signatures
	}
	switch {
	case list.Value == "":
	case !block.everyone:
		if (*in)[name].Value == "" {
			in.setInBlock(name, list.Value)
		}
	case c.Unreadable == "": // or else a file before it may have set this first
		in.set(name, list)
	}
}

// set records one algorithm list, by the block it is in.
func (c *SSHClientConfig) set(keyword, value, path string, block sshBlock) {
	if !block.everyone {
		// The first value wins, so one after that for every connection does
		// nothing (tried with OpenSSH 10.0's "ssh -G").
		setting := SSHClientHostSetting{Condition: block.condition, Value: value, File: path}
		switch {
		case keyword != "kexalgorithms" || c.KexAlgorithms != "":
		case !block.final:
			c.HostSettings = append(c.HostSettings, setting)
		case c.final.kex == "":
			c.finalHosts = append(c.finalHosts, setting)
		}
		return
	}
	if c.Unreadable != "" {
		return // a file before it may have set this first
	}
	switch {
	case keyword == "kexalgorithms" && block.final:
		setFirst(&c.final.kex, &c.final.kexFile, value, path)
	case keyword == "kexalgorithms":
		setFirst(&c.KexAlgorithms, &c.KexFile, value, path)
	case keyword == "ciphers" && block.final:
		setFirst(&c.final.ciphers, &c.final.ciphersFile, value, path)
	case keyword == "ciphers":
		setFirst(&c.Ciphers, &c.CiphersFile, value, path)
	case block.final:
		setFirst(&c.final.macs, &c.final.macsFile, value, path)
	default:
		setFirst(&c.MACs, &c.MACsFile, value, path)
	}
}

// namesEveryConnection says whether a Host or Match line applies to every
// connection: a "Host" line with a "*" pattern (and no "!" exclusion), or a
// "Match" line whose every condition is true for every connection: "all",
// "final", and "host", "originalhost", "user" or "localuser" with the pattern
// "*". Anything else is for some connections only. "Match exec" would need the
// command to be run, which a scan never does, so it is always "some
// connections". final says that "final" is among a Match line's conditions.
func namesEveryConnection(line string) (everyone, final bool) {
	words := strings.Fields(strings.ToLower(line))
	if words[0] == "host" {
		for _, pattern := range words[1:] {
			if strings.HasPrefix(pattern, "!") {
				return false, false
			}
			everyone = everyone || pattern == "*"
		}
		return everyone, false
	}
	words = words[1:]
	for len(words) > 0 {
		switch words[0] {
		case "all":
			words = words[1:]
		case "final":
			final = true
			words = words[1:]
		case "host", "originalhost", "user", "localuser":
			if len(words) < 2 || words[1] != "*" {
				return false, final
			}
			words = words[2:]
		default:
			return false, final
		}
	}
	return true, final
}

// include reads the files an Include line names, in name order. A name that
// is not complete is under the main ssh_config's folder, whichever file holds
// the line.
func (c *SSHClientConfig) include(files sshFiles, pattern string, block sshBlock, depth int) {
	// Windows' own ssh_config writes its folder this way.
	pattern = strings.Replace(pattern, "__PROGRAMDATA__", filepath.Dir(filepath.Dir(c.Path)), 1)
	if !filepath.IsAbs(pattern) && !strings.HasPrefix(pattern, "/") {
		pattern = filepath.Join(filepath.Dir(c.Path), pattern)
	}
	matches, err := files.match(pattern)
	if err != nil {
		if c.Unreadable == "" {
			c.Unreadable = filepath.Dir(pattern)
		}
		return
	}
	for _, path := range matches {
		c.read(files, path, block, depth+1)
	}
}
