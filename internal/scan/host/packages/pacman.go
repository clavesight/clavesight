package packages

// pacman is the package manager of Arch Linux and its relatives (Manjaro, EndeavourOS). Its
// records are read, and pacman is not run: they are plain text, with a folder for each package:
//
//	/var/lib/pacman/local/openssl-4.1.1-1/desc    %NAME%, %VERSION%, %ARCH% and more
//	/var/lib/pacman/local/openssl-4.1.1-1/files   %FILES%, and a name to a line: "usr/bin/openssl"
//
// Compared with "pacman -Q" and "pacman -Qo" of pacman 7.1.0 (2026-12-26).

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// ManagerPacman is the Manager of an Arch Linux package.
const ManagerPacman = "pacman"

// pacmanRecords is where pacman keeps what is installed. (Its DBPath setting can name another
// place, which is used for building other systems.)
const pacmanRecords = "/var/lib/pacman/local"

// Pacman reads pacman's records.
type Pacman struct {
	folder string
	distro string // for the packages' purls: "arch", "manjaro"

	installed map[string]Package // by the name of its folder; nil until read
	owners    map[string]string  // file asked about -> its package's folder, "" if none owns it
}

// FindPacman returns a Pacman if the system has its records, or nil. osID is the operating
// system's ID from os-release, for the purls.
func FindPacman(osID string) *Pacman {
	if info, err := os.Stat(pacmanRecords); err != nil || !info.IsDir() {
		return nil
	}
	return &Pacman{folder: pacmanRecords, distro: Distro(osID)}
}

// Name names the package manager.
func (p *Pacman) Name() string { return ManagerPacman }

// Installed lists every installed package.
func (p *Pacman) Installed() ([]Package, error) {
	entries, err := os.ReadDir(p.folder)
	if err != nil {
		return nil, fmt.Errorf("pacman's records: %v", err)
	}
	list := []Package{}
	p.installed = map[string]Package{}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue // ALPM_DB_VERSION
		}
		data, err := regularfile.Read(filepath.Join(p.folder, entry.Name(), "desc"))
		if errors.Is(err, fs.ErrNotExist) {
			continue // removed while we look
		}
		if err != nil {
			return nil, fmt.Errorf("pacman's records: %v", err)
		}
		if one, ok := parsePacmanDesc(string(data), p.distro); ok {
			list = append(list, one)
			p.installed[entry.Name()] = one
		}
	}
	return list, nil
}

// parsePacmanDesc reads a package's "desc": a name between percent signs, its value on the
// lines after it, and an empty line. A version is "[epoch:]version-release", as Debian's.
func parsePacmanDesc(text, distro string) (Package, bool) {
	values, field := map[string]string{}, ""
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
			field = ""
		case field == "" && len(line) > 2 && line[0] == '%' && line[len(line)-1] == '%':
			field = line
		case field != "" && values[field] == "":
			values[field] = line
		}
	}
	epoch, version, release := splitDebianVersion(values["%VERSION%"])
	return Package{Manager: ManagerPacman, Name: values["%NAME%"], Epoch: epoch, Version: version, Release: release,
		Arch: values["%ARCH%"], Distro: distro}, values["%NAME%"] != "" && version != ""
}

// Owner returns the package a file belongs to; found is false if no package owns it.
func (p *Pacman) Owner(path string) (owner Package, found bool, err error) {
	if _, asked := p.owners[path]; !asked {
		if err := p.look([]string{path}); err != nil {
			return Package{}, false, err
		}
	}
	owner, found = p.installed[p.owners[path]]
	return owner, found, nil
}

// Prefetch finds the owners of many files in one reading of the records. If that fails, Owner
// tries again, and says why it cannot.
func (p *Pacman) Prefetch(paths []string) { p.look(paths) }

// look finds the owners of the files. The lists of a desktop's packages have several hundred
// thousand names, so they are gone through each time, and not kept.
func (p *Pacman) look(paths []string) error {
	if p.installed == nil {
		if _, err := p.Installed(); err != nil {
			return err
		}
	}
	wanted := map[string][]string{} // the name in the lists -> the paths that mean it
	for _, path := range paths {
		for _, name := range []string{path, mergedUsrAlternative(path)} { // /lib is a link to /usr/lib
			if name != "" {
				wanted[name[1:]] = append(wanted[name[1:]], path)
			}
		}
	}
	found := map[string]string{}
	for folder := range p.installed {
		err := pacmanFiles(filepath.Join(p.folder, folder, "files"), func(name []byte) {
			for _, path := range wanted[string(name)] {
				found[path] = folder
			}
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("pacman's records: %v", err)
		}
	}
	if p.owners == nil {
		p.owners = map[string]string{}
	}
	for _, path := range paths {
		p.owners[path] = found[path]
	}
	return nil
}

// pacmanFiles calls each with every file in a package's list. What comes after the files
// ("%BACKUP%") is the settings files again, each with a hash, which match nothing.
func pacmanFiles(path string, each func(name []byte)) error {
	file, err := regularfile.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return eachPacmanFile(io.LimitReader(file, regularfile.MaxRead), each)
}

func eachPacmanFile(from io.Reader, each func(name []byte)) error {
	lines := bufio.NewScanner(from)
	for lines.Scan() {
		each(lines.Bytes())
	}
	return lines.Err()
}
