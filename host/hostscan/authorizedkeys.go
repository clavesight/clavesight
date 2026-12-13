package hostscan

// The keys that can log in to the OpenSSH server: each user's
// authorized_keys file. Whoever holds the private part of one can log in
// as that user without a password, and such keys are often added once
// and forgotten for years.
//
// What is reported (the user's choice, 2026-12-13): only the poor keys,
// by user ("alice: 3 RSA keys of 1024 bits"), with the file and line
// numbers so they can be found; every other key is only counted, by kind.
// "Poor" means the policy rejects the key for a reason other than being
// quantum-vulnerable: every SSH key in use today is that, and OpenSSH has
// no post-quantum key type for logging in yet, so counting it would list
// everyone. With the built-in policy that is RSA under 2048 bits, DSA,
// and kinds the policy does not know. Lines that trust a certificate
// authority ("cert-authority") are always listed. The comment at the end
// of a line (often an e-mail address or a laptop's name) is never kept.

import (
	"bufio"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/host/regularfile"
	"github.com/clavesight/clavesight/protocols/sshscan"
	"golang.org/x/crypto/ssh"
)

// AuthorizedKeys sums up the keys that can log in to an SSH server.
type AuthorizedKeys struct {
	// Files is AuthorizedKeysFile as in force (sshd's default if not
	// set); Command an AuthorizedKeysCommand, which is never run, so the
	// keys it gives are not known.
	Files   string `json:"files"`
	Command string `json:"command,omitempty"`

	// Users counts the users with at least one key, Keys the keys.
	Users int `json:"users"`
	Keys  int `json:"keys"`
	// Kinds counts the keys by kind, users not named.
	Kinds []AuthorizedKeyKind `json:"kinds,omitempty"`
	// Poor lists the keys the policy rejects for a reason other than
	// being quantum-vulnerable, by user, file and kind.
	Poor []PoorAuthorizedKeys `json:"poor,omitempty"`
	// Authorities are the lines that trust a certificate authority.
	Authorities []AuthorizedAuthority `json:"authorities,omitempty"`
	// NotRead counts the users whose files could not be read (most
	// often: not run as root, as home folders are private).
	NotRead int `json:"not_read,omitempty"`

	// all keeps every key read, for the policy step (apply.go), which
	// decides which are poor. It is not saved: a report read back from a
	// file keeps only the poor keys found when it was made.
	all []authorizedKey
}

// AuthorizedKeyKind is how many keys there are of one kind.
type AuthorizedKeyKind struct {
	Key       string `json:"key"` // "RSA 3072 bits", "Ed25519"
	Algorithm string `json:"algorithm"`
	Bits      int    `json:"bits,omitempty"`
	Curve     string `json:"curve,omitempty"`
	Count     int    `json:"count"`

	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// PoorAuthorizedKeys is one user's poor keys of one kind in one file.
type PoorAuthorizedKeys struct {
	User      string `json:"user"`
	File      string `json:"file"`
	Lines     []int  `json:"lines"`
	Key       string `json:"key"`
	Algorithm string `json:"algorithm"`
	Bits      int    `json:"bits,omitempty"`
	Curve     string `json:"curve,omitempty"`

	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// AuthorizedAuthority is a "cert-authority" line: the user lets in
// anyone with a certificate this authority signed. Classified as a root.
type AuthorizedAuthority struct {
	User      string `json:"user"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Key       string `json:"key"`
	Algorithm string `json:"algorithm"`
	Bits      int    `json:"bits,omitempty"`
	Curve     string `json:"curve,omitempty"`

	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// authorizedKey is one key line as read.
type authorizedKey struct {
	user, file string
	line       int
	algorithm  string
	bits       int
	curve      string
	authority  bool
}

// userHome is a user and their home folder.
type userHome struct{ name, home string }

// defaultAuthorizedKeysFile is sshd's default AuthorizedKeysFile.
const defaultAuthorizedKeysFile = ".ssh/authorized_keys .ssh/authorized_keys2"

// readAuthorizedKeys reads every user's authorized keys files, as the
// server's settings name them.
func readAuthorizedKeys(root, setting, command string) *AuthorizedKeys {
	result := &AuthorizedKeys{Files: setting, Kinds: []AuthorizedKeyKind{}}
	if setting == "" {
		result.Files = defaultAuthorizedKeysFile
	}
	if command != "" && !strings.EqualFold(command, "none") {
		result.Command = command
	}
	users, notRead := map[string]bool{}, map[string]bool{}
	seen := map[string]bool{}
	readFile := func(user, path string) {
		if seen[path] {
			return
		}
		seen[path] = true
		keys, err := readAuthorizedKeysFile(root, user, path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			notRead[user] = true
		case len(keys) > 0:
			users[user] = true
			result.all = append(result.all, keys...)
		}
	}
	if !strings.EqualFold(result.Files, "none") {
		for _, u := range machineUsers(root) {
			for _, pattern := range strings.Fields(result.Files) {
				readFile(u.name, authorizedKeysPath(pattern, u))
			}
		}
	}
	// Windows' own sshd_config sends administrators to one shared file,
	// in a Match block (which is not read), so it is looked at directly.
	if runtime.GOOS == "windows" && root == "" {
		readFile("administrators", filepath.Join(os.Getenv("ProgramData"), "ssh", "administrators_authorized_keys"))
	}
	result.Users, result.Keys, result.NotRead = len(users), len(result.all), len(notRead)
	return result
}

// authorizedKeysPath turns one AuthorizedKeysFile entry into a user's
// file: %h is the home folder, %u the user name, %% a percent sign, and a
// relative path is under the home folder.
func authorizedKeysPath(pattern string, u userHome) string {
	path := strings.NewReplacer("%%", "%", "%h", u.home, "%u", u.name).Replace(pattern)
	if !filepath.IsAbs(path) && !strings.HasPrefix(path, "/") {
		path = filepath.Join(u.home, path)
	}
	return path
}

// machineUsers lists the users and their home folders: /etc/passwd, or on
// Windows the folders in C:\Users. Accounts that share a home folder (or
// have none, "/") are read once.
func machineUsers(root string) []userHome {
	users := []userHome{}
	if runtime.GOOS == "windows" && root == "" {
		folder := filepath.Join(os.Getenv("SystemDrive")+`\`, "Users")
		entries, _ := os.ReadDir(folder)
		for _, entry := range entries {
			switch strings.ToLower(entry.Name()) {
			case "public", "default", "default user", "all users":
				continue
			}
			if entry.IsDir() {
				users = append(users, userHome{entry.Name(), filepath.Join(folder, entry.Name())})
			}
		}
		return users
	}
	file, err := os.Open(filepath.Join(root, "etc/passwd"))
	if err != nil {
		return users
	}
	defer file.Close()
	homes := map[string]bool{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		// name:password:uid:gid:full name:home:shell
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) < 7 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		home := fields[5]
		if home == "" || home == "/" || homes[home] {
			continue
		}
		homes[home] = true
		users = append(users, userHome{fields[0], home})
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
		described, ok := sshscan.ParsePublicKeyBlob(publicKey.Marshal())
		if !ok {
			key.algorithm = "not understood"
		} else {
			key.algorithm, key.bits, key.curve = described.Algorithm, described.Bits, described.Curve
			if key.algorithm == "ssh-dss" {
				key.algorithm = "DSA"
			}
		}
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
func kindsOf(keys []authorizedKey, text func(algorithm string, bits int, curve string) string) []AuthorizedKeyKind {
	at := map[string]int{}
	kinds := []AuthorizedKeyKind{}
	for _, k := range keys {
		name := text(k.algorithm, k.bits, k.curve)
		if i, seen := at[name]; seen {
			kinds[i].Count++
			continue
		}
		at[name] = len(kinds)
		kinds = append(kinds, AuthorizedKeyKind{Key: name, Algorithm: k.algorithm, Bits: k.bits, Curve: k.curve, Count: 1})
	}
	sort.SliceStable(kinds, func(i, j int) bool { return kinds[i].Count > kinds[j].Count })
	return kinds
}
