package signingkeys

// pacman (Arch Linux and its family) keeps the keys of all its packagers in a GnuPG folder,
// and accepts a signature only by one that GnuPG holds to be valid: vouched for by enough of
// the distribution's main keys. The rest of the keyring (half of Arch's) is trusted for
// nothing, and is left out.
//
// The settings are in /etc/pacman.conf: "SigLevel" for all, and for each repository, which
// changes only what it names. Each expectation in the tests is what "pacman-conf" of pacman
// 7.1.0 said of the same file (2026-12-26).

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// PacmanKeyrings gives the keyring that pacman trusts, with the repositories that are checked
// with it, and the repositories whose packages are accepted without a signature.
func PacmanKeyrings(root string) (keyrings []Keyring, unsigned []string) {
	settings := &pacmanSettings{root: root, folder: "/etc/pacman.d/gnupg", level: pacmanLevel{packages: true, list: true}}
	settings.read(filepath.Join(root, "etc/pacman.conf"), 0)

	checked, everyKey := []string{}, false
	for _, repository := range settings.repositories {
		level := settings.level
		for _, word := range repository.words {
			level.set(word)
		}
		if !level.packages && !level.list {
			unsigned = appendNew(unsigned, repository.name)
			continue
		}
		checked = appendNew(checked, repository.name)
		everyKey = everyKey || level.packages && level.anyForPackages || level.list && level.anyForList
	}
	if len(checked) == 0 {
		return nil, unsigned
	}
	keyring := Keyring{Manager: "pacman", Path: strings.TrimSuffix(settings.folder, "/") + "/pubring.gpg", Repositories: checked}
	if !exists(filepath.Join(root, keyring.Path)) {
		return nil, unsigned // not set up yet: pacman then accepts nothing
	}
	if !everyKey {
		var err error
		if keyring.Trusted, err = validKeys(filepath.Join(root, settings.folder, "trustdb.gpg")); err != nil {
			keyring.Problem = "not read, as it is not known which of its keys are trusted: " + err.Error()
		}
	}
	return []Keyring{keyring}, unsigned
}

// pacmanLevel is what a SigLevel comes to. packages and list say whether a signature is
// required, and the other two whether any key of the keyring will do for it.
type pacmanLevel struct {
	packages, list             bool
	anyForPackages, anyForList bool
}

// set takes in one word of a SigLevel. With no "Package" or "Database" in front it is for both.
func (l *pacmanLevel) set(word string) {
	forPackages, forList := true, true
	if rest, found := strings.CutPrefix(word, "Package"); found {
		word, forList = rest, false
	} else if rest, found := strings.CutPrefix(word, "Database"); found {
		word, forPackages = rest, false
	}
	change := func(packages, list *bool, to bool) {
		if forPackages {
			*packages = to
		}
		if forList {
			*list = to
		}
	}
	switch word {
	case "Required":
		change(&l.packages, &l.list, true)
	case "Never", "Optional": // "Optional" checks a signature, and accepts a package with none
		change(&l.packages, &l.list, false)
	case "TrustAll":
		change(&l.anyForPackages, &l.anyForList, true)
	case "TrustedOnly":
		change(&l.anyForPackages, &l.anyForList, false)
	}
}

// pacmanRepository is a section of pacman.conf, with the words of its own SigLevel lines.
type pacmanRepository struct {
	name  string
	words []string
}

// pacmanSettings is what was read of pacman.conf.
type pacmanSettings struct {
	root         string
	folder       string // GPGDir
	level        pacmanLevel
	repositories []pacmanRepository
	inOptions    bool
}

// maxPacmanIncludes is pacman's own limit for files that include each other.
const maxPacmanIncludes = 10

// read reads one file. A file that is included goes on in the section that includes it.
func (s *pacmanSettings) read(file string, depth int) {
	data, err := regularfile.Read(file)
	if err != nil || depth > maxPacmanIncludes {
		return
	}
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") {
			name := line[1 : len(line)-1]
			if s.inOptions = name == "options"; !s.inOptions {
				s.repositories = append(s.repositories, pacmanRepository{name: name})
			}
			continue
		}
		name, value, _ := strings.Cut(line, "=")
		value = strings.TrimSpace(value)
		switch name = strings.TrimSpace(name); {
		case name == "Include" && value != "":
			for _, included := range globFiles(filepath.Join(s.root, value)) {
				s.read(included, depth+1)
			}
		case name == "GPGDir" && s.inOptions && value != "":
			s.folder = value
		case name == "SigLevel" && s.inOptions:
			for _, word := range strings.Fields(value) {
				s.level.set(word)
			}
		case name == "SigLevel" && len(s.repositories) > 0:
			last := &s.repositories[len(s.repositories)-1]
			last.words = append(last.words, strings.Fields(value)...)
		}
	}
}

// GnuPG's trustdb.gpg (g10/tdbio.h in its source) is a row of records of 40 bytes.
const (
	trustRecord    = 40
	trustOfKey     = 12 // a key's fingerprint, and the number of the first record of its names
	trustOfName    = 13 // how far one of the names is valid, and the number of the next
	validFully     = 5  // enough keys that are trusted have signed it
	validUltimate  = 6  // it is the machine's own
	maxNamesOfKeys = 1000
)

// validKeys gives the fingerprints of the keys that GnuPG has worked out to be valid. Of the
// 183 keys of Arch's keyring, it gives the same 84 as gpg does (2026-12-26).
func validKeys(file string) (map[string]bool, error) {
	data, err := regularfile.Read(file)
	if err != nil {
		return nil, err
	}
	return parseTrustDB(data)
}

func parseTrustDB(data []byte) (map[string]bool, error) {
	if len(data) < trustRecord || string(data[1:4]) != "gpg" || data[4] != 3 {
		return nil, errors.New("not a trust database of a known version")
	}
	count := len(data) / trustRecord
	record := func(i int) []byte { return data[i*trustRecord : (i+1)*trustRecord] }
	valid := map[string]bool{}
	for i := range count {
		key := record(i)
		if key[0] != trustOfKey {
			continue
		}
		next := int64(binary.BigEndian.Uint32(key[26:]))
		for range maxNamesOfKeys { // a damaged file can lead round in a circle
			if next == 0 || next >= int64(count) || record(int(next))[0] != trustOfName {
				break
			}
			name := record(int(next))
			if validity := name[22] & 15; validity == validFully || validity == validUltimate {
				valid[strings.ToUpper(hex.EncodeToString(key[2:22]))] = true
				break
			}
			next = int64(binary.BigEndian.Uint32(name[23:]))
		}
	}
	return valid, nil
}
