package processreport

// What programs are started with: a variable in the environment or an option
// on the command line can override the files that a scan reads.
//
// Both can hold passwords. A check therefore names each setting it wants
// (StartSetting), and the package running gives it those and nothing else.

import (
	"path"
	"strings"
)

// StartSetting is one setting a check wants to know of running programs.
type StartSetting struct {
	// Name is what its value is kept under in Process.Settings: the
	// variable's or the option's own name.
	Name string

	// Variables are the environment variables it is read from. No other is
	// looked at.
	Variables []string

	// Arguments is true if it can be on the command line as well.
	Arguments bool

	// InContainers is true if it is wanted of the programs in running
	// containers too (Linux), and not only of the machine's own.
	InContainers bool

	// UsedBy says whether a program takes any notice of the setting. The
	// environment of a program that uses none is not opened.
	UsedBy func(program Program) bool

	// Value picks the setting out, "" if it is not there. What it returns is
	// kept and can be shown in a report, so it must be the setting and
	// nothing more. It is dropped if it is very long or has control
	// characters.
	Value func(start Start) string
}

// Program is what StartSetting.UsedBy goes by.
type Program struct {
	Name  string   // its file's name, in lower case, without the folder
	File  string   // where its file can be read
	Files []string // the files it has loaded
	Java  bool
}

// Uses says whether the program has loaded a file whose name (in lower case)
// starts like this.
func (p Program) Uses(prefix string) bool {
	for _, file := range p.Files {
		if strings.HasPrefix(strings.ToLower(file[strings.LastIndexAny(file, `/\`)+1:]), prefix) {
			return true
		}
	}
	return false
}

// Start is how one program was started, as far as a setting may see it.
type Start struct {
	Variables map[string]string // those of the setting's that are set
	Arguments []string          // the command line, for a setting with Arguments
	Folder    string            // the folder it was started in, "" if not known
}

// FullName makes a relative file name full, if the folder is known.
func (s Start) FullName(name string) string {
	if name == "" || s.Folder == "" || Absolute(name) {
		return name
	}
	return path.Join(s.Folder, name)
}

// Absolute says whether a path is a full one on Linux or Windows ("C:\app",
// "C:/app", or a network path "\\\\host\\share").
func Absolute(name string) bool {
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, `\\`) {
		return true
	}
	return len(name) >= 3 && name[1] == ':' && (name[2] == '\\' || name[2] == '/') &&
		(name[0] >= 'A' && name[0] <= 'Z' || name[0] >= 'a' && name[0] <= 'z')
}
