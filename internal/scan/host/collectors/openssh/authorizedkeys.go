package openssh

// Reading the keys that can log in to the OpenSSH server: each user's
// authorized_keys file. Whoever holds the private part of one can log in
// as that user without a password, and such keys are often added once
// and forgotten for years.
//
// What is reported (the user's choice, 2026-12-13): only the poor keys,
// by user ("alice: 3 RSA keys of 1024 bits"), with the file and line
// numbers so they can be found; every other key is only counted, by kind.
// "Poor" means the policy rejects the key for a reason other than being
// quantum-vulnerable: the common key types all are, so listing them would
// list nearly every key. With the built-in policy that is RSA under 2048
// bits, DSA, and kinds the policy does not know. Lines that trust a
// certificate authority ("cert-authority") are always listed. The comment at
// the end of a line (often an e-mail address or a laptop's name) is never kept.

import (
	"bufio"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"

	"github.com/clavesight/clavesight/internal/data/certinfo"
	"github.com/clavesight/clavesight/internal/data/report/opensshreport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/data/sshkey"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// authorizedKey is one key line as read.
type authorizedKey struct {
	user, file string
	line       int
	algorithm  string
	bits       int
	curve      string
	authority  bool
}

// userHome is a user, their home folder and their number ("" if not known).
type userHome struct{ name, home, id string }

// defaultAuthorizedKeysFile is sshd's default AuthorizedKeysFile.
const defaultAuthorizedKeysFile = ".ssh/authorized_keys .ssh/authorized_keys2"

// readAuthorizedKeys reads every user's authorized keys files, as the
// server's settings name them. It returns the counts for the report, and
// every key read, which sortAuthorizedKeys sorts into the
// report's lists.
func readAuthorizedKeys(root, setting, command string) (*opensshreport.AuthorizedKeys, []authorizedKey) {
	result := &opensshreport.AuthorizedKeys{Files: setting, Kinds: []opensshreport.AuthorizedKeyKind{}}
	if setting == "" {
		result.Files = defaultAuthorizedKeysFile
	}
	if command != "" && !strings.EqualFold(command, "none") {
		result.Command = command
	}
	users, notRead := map[string]bool{}, map[string]bool{}
	seen := map[string]bool{}
	var all []authorizedKey
	readFile := func(user, path string) {
		if seen[path] {
			return
		}
		seen[path] = true
		keys, err := readAuthorizedKeysFile(root, user, path)
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR): // or a home of /dev/null (Alpine)
		case err != nil:
			notRead[user] = true
		case len(keys) > 0:
			users[user] = true
			all = append(all, keys...)
		}
	}
	for _, u := range machineUsers(root) {
		for _, pattern := range sysconfig.SSHWords(result.Files) {
			if !strings.EqualFold(pattern, "none") { // no file, as sshd reads it
				readFile(u.name, authorizedKeysPath(pattern, u))
			}
		}
	}
	// Windows' own sshd_config sends administrators to one shared file,
	// in a Match block (which is not read), so it is looked at directly.
	if runtime.GOOS == "windows" && root == "" {
		readFile("administrators", filepath.Join(os.Getenv("ProgramData"), "ssh", "administrators_authorized_keys"))
	}
	result.Users, result.Keys, result.NotRead = len(users), len(all), len(notRead)
	return result, all
}

// authorizedKeysPath turns one AuthorizedKeysFile entry into a user's
// file: %h is the home folder, %u the user name, %U the user's number, %% a
// percent sign, and a relative path is under the home folder.
func authorizedKeysPath(pattern string, u userHome) string {
	path := strings.NewReplacer("%%", "%", "%h", u.home, "%u", u.name, "%U", u.id).Replace(pattern)
	if !filepath.IsAbs(path) && !strings.HasPrefix(path, "/") {
		path = filepath.Join(u.home, path)
	}
	return path
}

// machineUsers lists the users and their home folders. Several can share one
// (FreeBSD's root, toor and daemon have /root): all are listed, as their keys
// may be kept by name, and a file they share is read once.
func machineUsers(root string) []userHome {
	switch {
	case runtime.GOOS == "windows" && root == "":
		return homeFolders("", filepath.Join(os.Getenv("SystemDrive")+`\`, "Users"))
	case runtime.GOOS == "darwin":
		// A Mac's /etc/passwd has only the system's own accounts: people's
		// are in its directory service, and their homes in /Users.
		return append(passwdUsers(root), homeFolders(root, "/Users")...)
	}
	return passwdUsers(root)
}

// homeFolders gives a user for each folder in the one that holds the homes, but
// for those that Windows and macOS keep there for everyone. Their numbers are
// not known.
func homeFolders(root, folder string) []userHome {
	users := []userHome{}
	entries, _ := os.ReadDir(filepath.Join(root, folder))
	for _, entry := range entries {
		switch strings.ToLower(entry.Name()) {
		case "public", "default", "default user", "all users", "shared":
			continue
		}
		if entry.IsDir() {
			users = append(users, userHome{name: entry.Name(), home: filepath.Join(folder, entry.Name())})
		}
	}
	return users
}

// passwdUsers reads the users in /etc/passwd.
func passwdUsers(root string) []userHome {
	users := []userHome{}
	file, err := regularfile.Open(filepath.Join(root, "etc/passwd"))
	if err != nil {
		return users
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		// name:password:uid:gid:full name:home:shell
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) < 7 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		home := fields[5]
		if home == "" {
			home = "/"
		}
		users = append(users, userHome{name: fields[0], home: home, id: fields[2]})
	}
	return users
}

// readAuthorizedKeysFile reads one file's keys. A line can start with
// options ("command=...", "cert-authority"); Go's ssh package reads
// those. The comment is not kept.
func readAuthorizedKeysFile(root, user, path string) ([]authorizedKey, error) {
	full := path
	if root != "" && root != "/" {
		full = filepath.Join(root, path)
	}
	data, err := regularfile.Read(full)
	if err != nil {
		return nil, err
	}
	keys := []authorizedKey{}
	for number, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key := authorizedKey{user: user, file: path, line: number + 1}
		publicKey, _, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			key.algorithm = keyTypeWord(line)
			keys = append(keys, key)
			continue
		}
		described := sshkey.Describe(publicKey)
		key.algorithm, key.bits, key.curve = described.Algorithm, int(described.Bits), described.Curve
		for _, option := range options {
			if strings.EqualFold(option, "cert-authority") {
				key.authority = true
			}
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// keyTypeWord names the kind of key on a line Go's ssh package cannot
// read: DSA ("ssh-dss", which it no longer reads at all), or another type
// word ("ssh-...", "ecdsa-...", "sk-..."), or "not understood".
func keyTypeWord(line string) string {
	for _, field := range strings.Fields(line) {
		switch {
		case field == "ssh-dss":
			return "DSA"
		case strings.HasPrefix(field, "ssh-") || strings.HasPrefix(field, "ecdsa-") || strings.HasPrefix(field, "sk-"):
			return field
		}
	}
	return "not understood"
}

// kindsOf counts keys by kind, most first.
func kindsOf(keys []authorizedKey, text func(algorithm string, bits int, curve string) string) []opensshreport.AuthorizedKeyKind {
	at := map[string]int{}
	kinds := []opensshreport.AuthorizedKeyKind{}
	for _, k := range keys {
		name := text(k.algorithm, k.bits, k.curve)
		if i, seen := at[name]; seen {
			kinds[i].Count++
			continue
		}
		at[name] = len(kinds)
		kinds = append(kinds, opensshreport.AuthorizedKeyKind{Key: name, Algorithm: k.algorithm, Bits: scalar.Bits(k.bits), Curve: k.curve, Count: 1})
	}
	sort.SliceStable(kinds, func(i, j int) bool { return kinds[i].Count > kinds[j].Count })
	return kinds
}

// sortAuthorizedKeys sorts every key a fresh scan read into each SSH
// server's report: a certificate authority line is listed on its own, the
// others by user, file and kind, and counted by kind. Which keys are poor
// is decided later, by the policy (package subject/openssh).
func sortAuthorizedKeys(keysOf map[*opensshreport.AuthorizedKeys][]authorizedKey) {
	for a, keys := range keysOf {
		ordinary := []authorizedKey{}
		at := map[string]int{} // user, file and kind: place in a.UserKeys
		a.UserKeys, a.Authorities = nil, nil
		for _, k := range keys {
			text := certinfo.KeyText(k.algorithm, k.bits, k.curve)
			if k.authority {
				a.Authorities = append(a.Authorities, opensshreport.AuthorizedAuthority{User: k.user, File: k.file, Line: k.line,
					Key: text, Algorithm: k.algorithm, Bits: scalar.Bits(k.bits), Curve: k.curve})
				continue
			}
			ordinary = append(ordinary, k)
			id := k.user + "\x00" + k.file + "\x00" + text
			i, seen := at[id]
			if !seen {
				i = len(a.UserKeys)
				at[id] = i
				a.UserKeys = append(a.UserKeys, opensshreport.UserKey{User: k.user, File: k.file, Key: text,
					Algorithm: k.algorithm, Bits: scalar.Bits(k.bits), Curve: k.curve})
			}
			a.UserKeys[i].Lines = append(a.UserKeys[i].Lines, k.line)
		}
		a.Kinds = kindsOf(ordinary, certinfo.KeyText)
	}
}
