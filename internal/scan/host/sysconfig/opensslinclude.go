package sysconfig

// Reading the text of an OpenSSL configuration file, and of the files it includes.
//
// OpenSSL reads an included file as though its text stood in place of the
// ".include" line (tried with OpenSSL 3.5, December 2026):
//
//   - it starts in the section that the line is in, and the section it ends in
//     goes on after the line. Red Hat's crypto policy file ends in "[req]", which
//     leaves a setting that follows its ".include" line without effect;
//   - of two settings with one name in a section, the last counts;
//   - a folder stands for the files in it that end in ".cnf" or ".conf", in the
//     order that the file system gives them, which need not be that of their names.
//     Folders in it are passed over, and so is a folder that one of its files
//     includes;
//   - a file or folder that does not exist is passed over;
//   - a name that is not a full path starts from the folder in the program's
//     OPENSSL_CONF_INCLUDE ("/" if that is empty), if not from the file's own
//     ".pragma includedir:", and if not from the folder the program is in. That of the
//     file itself plays no part.
//
// Ubuntu's openssl.cnf ends with two such folders, and Red Hat's has one, all for an
// administrator's own files.

import (
	"cmp"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// openSSLFiles is where the files are read from: this machine, or a container
// (containers.View).
type openSSLFiles interface {
	// Locate gives where on this machine to read a file.
	Locate(name string) string
	// Names lists what is in a folder.
	Names(folder string) ([]string, error)
}

// machineFiles are this machine's own.
type machineFiles struct{}

func (machineFiles) Locate(name string) string { return filepath.FromSlash(name) }

// Names leaves the names in the order that OpenSSL gets them in too.
func (machineFiles) Names(folder string) ([]string, error) {
	file, err := os.Open(filepath.FromSlash(folder))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return file.Readdirnames(-1)
}

// IncludesFrom is what a program's start says of included files whose names are not full
// paths. Without it such a file is not read, unless the configuration says itself where it is.
type IncludesFrom struct {
	Variable string // OPENSSL_CONF_INCLUDE as a full path, "" if it is not set
	Folder   string // the folder the program is in, "" if not known. It can have changed since
}

// maxIncluded is how many files are read for one configuration, in case files
// include each other many times over.
const maxIncluded = 200

// openSSLReader reads one configuration.
type openSSLReader struct {
	files    openSSLFiles
	from     IncludesFrom
	config   *OpenSSLConfig
	sections map[string]map[string]openSSLValue // by the section's name, "" for the start

	section  string // the one being read
	settings int    // how many so far
	// dollarInNames is ".pragma dollarid:on": "$" is then part of a name, and only ${...} and
	// $(...) are variables.
	dollarInNames bool
	includeDir    string // from ".pragma includedir:", where relative names start
	included      int    // how many files so far
}

// place is how the reader came to a file.
type place struct {
	open     []string // the files that are being read, which led to this one
	inFolder bool     // one of them is in a folder that was included
	policy   bool     // one of them is the crypto policy's
}

// read reads the text of one file.
func (r *openSSLReader) read(file, text string, at place) {
	at.open = append(slices.Clone(at.open), file)
	for _, line := range openSSLLines(text) {
		if comment := strings.Index(line, "#"); comment >= 0 {
			line = line[:comment]
		}
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			r.section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if name, is := directive(line, ".include"); is {
			r.include(r.expand(name), at)
			continue
		}
		if pragma, is := directive(line, ".pragma"); is {
			if folder, is := strings.CutPrefix(pragma, "includedir:"); is {
				r.includeDir = strings.TrimSpace(folder)
			}
			if state, is := strings.CutPrefix(pragma, "dollarid:"); is {
				state = strings.ToLower(strings.TrimSpace(state))
				r.dollarInNames = state == "on" || state == "true"
			}
			continue
		}
		if name, value, found := strings.Cut(line, "="); found {
			r.set(strings.TrimSpace(name), withoutQuotes(r.expand(value)), file, at.policy)
		}
	}
}

// openSSLLines splits a file into lines. One that ends with "\" goes on in the next.
func openSSLLines(text string) []string {
	lines := []string{}
	unfinished := ""
	for _, line := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		line = unfinished + strings.TrimSuffix(line, "\r")
		unfinished = ""
		if strings.HasSuffix(line, `\`) && !strings.HasSuffix(line, `\\`) {
			unfinished = strings.TrimSuffix(line, `\`)
			continue
		}
		lines = append(lines, line)
	}
	if unfinished != "" {
		lines = append(lines, unfinished)
	}
	return lines
}

// directive gives what follows a word such as ".include", which a space or "="
// ends, or both do.
func directive(line, word string) (value string, is bool) {
	rest, found := strings.CutPrefix(line, word)
	if !found || rest == "" || !strings.ContainsAny(rest[:1], " \t=") {
		return "", false
	}
	return withoutQuotes(strings.TrimPrefix(strings.TrimSpace(rest), "=")), true
}

func withoutQuotes(value string) string {
	return strings.Trim(strings.TrimSpace(value), `"'`)
}

// set keeps a setting. "section::name" is one of another section.
func (r *openSSLReader) set(name, value, file string, policy bool) {
	section := r.section
	if other, own, found := strings.Cut(name, "::"); found {
		section, name = other, own
	}
	if r.sections[section] == nil {
		r.sections[section] = map[string]openSSLValue{}
	}
	r.settings++
	r.sections[section][name] = openSSLValue{text: value, file: file, policy: policy, order: r.settings}
	if tlsSettingNames[opensslrules.SettingName(name)] && !policy {
		r.config.Settings = append(r.config.Settings, OpenSSLSetting{Text: name + " = " + value, File: file})
	}
}

// include reads the file, or the files of the folder, that a line names.
func (r *openSSLReader) include(name string, at place) {
	r.config.Includes = append(r.config.Includes, name)
	if strings.Contains(name, "/crypto-policies/") {
		r.config.UsesCryptoPolicy, at.policy = true, true
	}
	if name == "" {
		return
	}
	if strings.Contains(name, "$") {
		r.unread(name, at, "its name has a variable in it that the file does not set")
		return
	}
	absolute := func(name string) bool { return path.IsAbs(name) || filepath.IsAbs(name) }
	if !absolute(name) {
		r.config.RelativeIncludes = true
		if folder := cmp.Or(r.from.Variable, r.includeDir); folder != "" {
			name = path.Join(filepath.ToSlash(folder), name)
		}
	}
	const depends = "its name is not a full path, and depends on the folder that a program is started in"
	short := "" // the name, if it is only likely where the file is
	if !absolute(name) {
		if r.from.Folder == "" {
			r.unread(name, at, depends)
			return
		}
		short, name = name, path.Join(filepath.ToSlash(r.from.Folder), name)
	}
	info, err := regularfile.Stat(r.files.Locate(name))
	if short != "" && errors.Is(err, fs.ErrNotExist) {
		r.unread(short, at, depends)
		return
	}
	if err != nil {
		r.failed(name, at, err)
		return
	}
	if !info.IsDir() {
		r.includeFile(name, at)
		return
	}
	if at.inFolder {
		return
	}
	names, err := r.files.Names(name)
	if err != nil {
		r.failed(name, at, err)
		return
	}
	at.inFolder = true
	for _, one := range names {
		ending := strings.ToLower(path.Ext(one))
		if ending != ".cnf" && ending != ".conf" {
			continue
		}
		one = path.Join(name, one)
		if info, err := regularfile.Stat(r.files.Locate(one)); err != nil || !info.IsDir() { // an error is for includeFile to report
			r.includeFile(one, at)
		}
	}
}

// includeFile reads one included file. OpenSSL never finishes with a file that
// includes itself, which is passed over here.
func (r *openSSLReader) includeFile(name string, at place) {
	same := func(open string) bool { return filepath.ToSlash(open) == filepath.ToSlash(name) } // Windows takes both separators
	if slices.ContainsFunc(at.open, same) {
		return
	}
	if r.included++; r.included > maxIncluded {
		if r.included == maxIncluded+1 {
			r.unread(name, at, "too many files are included")
		}
		return
	}
	data, err := regularfile.Read(r.files.Locate(name))
	if err != nil {
		r.failed(name, at, err)
		return
	}
	r.read(name, string(data), at)
}

// failed notes a file that could not be read, unless it is not there.
func (r *openSSLReader) failed(name string, at place, err error) {
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	reason := err.Error()
	if errors.Is(err, fs.ErrPermission) {
		reason = "permission denied"
	}
	r.unread(name, at, reason)
}

// unread notes a file that was not read. The crypto policy's is left out: it is read
// separately, and that says so.
func (r *openSSLReader) unread(name string, at place, reason string) {
	if at.policy {
		return
	}
	r.config.Unread = append(r.config.Unread, "`"+name+"`, which `"+at.open[len(at.open)-1]+"` includes, was not read: "+reason)
}
