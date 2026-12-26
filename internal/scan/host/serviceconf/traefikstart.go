package serviceconf

// How a running Traefik was started, which says where its settings are. This matters most
// in a container, where they are seldom in /etc/traefik.
//
// Tried with 3.7.23 and 3.8.3 (2026-12-24 and 2026-12-26). It uses the first of these that
// there is, and that one alone:
//
//  1. the file that --configFile names (there is no variable for it);
//  2. a settings file that it looks for itself, "traefik.toml", "traefik.yaml" or
//     "traefik.yml", in that order, in each of these folders in turn: /etc/traefik,
//     $XDG_CONFIG_HOME, $HOME/.config and the folder it was started in. Where
//     XDG_CONFIG_HOME is not set, as is usual, its place is taken by "/";
//  3. its options, if it was given any at all;
//  4. its variables, in capitals only.
//
// An option's value can follow "=" or be the next argument, after one dash or two
// and in any capitals; a later one takes the place of an earlier one. A folder is
// used and not a file if both are named.
//
// A name that is not full starts from the folder Traefik was started in, in its settings
// file too, and not from that file's own folder.

import (
	"encoding/json"
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
)

// What Traefik is asked for. The first three are also the names of its options.
const (
	TraefikConfigOption = "configFile"
	TraefikFolderOption = "providers.file.directory"
	TraefikFileOption   = "providers.file.filename"
	// TraefikTransport is for the options about the servers behind Traefik.
	TraefikTransport = "serversTransport"
	// TraefikFolders is for the folders where it looks for a settings file.
	TraefikFolders = "traefik folders"
)

// traefikFolderList is what is kept under TraefikFolders, as JSON.
type traefikFolderList struct {
	Look    []string `json:"look"`    // where it looks after /etc/traefik, in order
	Started string   `json:"started"` // the folder it was started in, "" if not known
}

// traefikStartSettings asks for the options, for the variables that stand for two of them,
// and for the two variables that say which folders Traefik looks in.
func traefikStartSettings() []processreport.StartSetting {
	isTraefik := func(program processreport.Program) bool { return program.Name == "traefik" }
	setting := func(option string, variables ...string) processreport.StartSetting {
		return processreport.StartSetting{Name: option, Variables: variables, Arguments: true, InContainers: true, UsedBy: isTraefik,
			Value: func(start processreport.Start) string {
				value := traefikArgument(start.Arguments, option)
				if !slices.ContainsFunc(start.Arguments, isOption) {
					for _, variable := range variables {
						value = start.Variables[variable]
					}
				}
				return start.FullName(value)
			}}
	}
	return []processreport.StartSetting{
		setting(TraefikConfigOption),
		setting(TraefikFolderOption, "TRAEFIK_PROVIDERS_FILE_DIRECTORY"),
		setting(TraefikFileOption, "TRAEFIK_PROVIDERS_FILE_FILENAME"),
		{Name: TraefikTransport, Arguments: true, InContainers: true, UsedBy: isTraefik,
			Value: func(start processreport.Start) string { return traefikGiven(start.Arguments) }},
		{Name: TraefikFolders, Variables: []string{"XDG_CONFIG_HOME", "HOME"}, InContainers: true, UsedBy: isTraefik, Value: traefikLooks},
	}
}

// traefikLooks gives the folders as JSON.
func traefikLooks(start processreport.Start) string {
	folders := traefikFolderList{Started: start.Folder, Look: []string{}}
	// Traefik puts "/" after each variable, so one that is not set leaves "/".
	for _, folder := range []string{start.Variables["XDG_CONFIG_HOME"] + "/", start.Variables["HOME"] + "/.config", start.Folder} {
		if folder = start.FullName(folder); path.IsAbs(folder) {
			folders.Look = append(folders.Look, path.Clean(folder))
		}
	}
	text, err := json.Marshal(folders)
	if err != nil {
		return ""
	}
	return string(text)
}

// isOption says whether an argument is an option, and not a command or a value.
func isOption(argument string) bool { return strings.HasPrefix(argument, "-") }

// traefikArgument gives the value of an option on Traefik's command line, "" if
// it is not there.
func traefikArgument(arguments []string, option string) string {
	found := ""
	for i, argument := range arguments {
		name, dashed := strings.CutPrefix(argument, "-")
		name, value, joined := strings.Cut(strings.TrimPrefix(name, "-"), "=")
		if !dashed || !strings.EqualFold(name, option) {
			continue
		}
		if !joined && i+1 < len(arguments) {
			value = arguments[i+1]
		}
		found = value
	}
	return found
}

// traefikGiven gives the options about the servers behind Traefik as JSON, "" for none.
func traefikGiven(arguments []string) string {
	given := []Given{}
	for _, name := range traefikGivenNames {
		if value := traefikArgument(arguments, name); value != "" {
			given = append(given, Given{Name: name, Value: value})
		}
	}
	text, err := json.Marshal(given)
	if err != nil || len(given) == 0 {
		return ""
	}
	return string(text)
}

// TraefikStart is how one Traefik was started.
type TraefikStart struct {
	config  string // the file that --configFile names, "" for none
	from    string // the file or folder with its dynamic settings, "" for none
	given   []Given
	folders traefikFolderList
}

// traefikStart gives how a process was started, nil if it is not Traefik.
func traefikStart(process processreport.Process) *TraefikStart {
	if path.Base(process.Program) != "traefik" {
		return nil
	}
	start := &TraefikStart{config: process.Settings[TraefikConfigOption], from: process.Settings[TraefikFolderOption]}
	if start.from == "" {
		start.from = process.Settings[TraefikFileOption]
	}
	// What cannot be read was not kept, and is then not known: the rest still counts.
	if json.Unmarshal([]byte(process.Settings[TraefikTransport]), &start.given) != nil {
		start.given = nil
	}
	if json.Unmarshal([]byte(process.Settings[TraefikFolders]), &start.folders) != nil {
		start.folders = traefikFolderList{}
	}
	return start
}

// TraefikRead is what a running Traefik uses.
type TraefikRead struct {
	static, dynamic []textFile
	given           []Given
	names           namesFrom // where names in the files start
	// Alone says that a settings file outside the usual places was used, so nothing in
	// those places counts.
	Alone bool
}

// Read finds the settings. root is where the process's files are seen.
func (s *TraefikStart) Read(root string) TraefikRead {
	read := s.find(root)
	read.names = namesFrom{root, s.folders.Started}
	return read
}

// find is Read without the names.
func (s *TraefikStart) find(root string) TraefikRead {
	if s.config != "" {
		if !path.IsAbs(s.config) {
			return TraefikRead{} // nor is it known whether the file is there
		}
		if static, dynamic := traefikTextsIn(root, s.folders.Started, []string{s.config}, nil); len(static) > 0 {
			return TraefikRead{static: static, dynamic: dynamic, Alone: true}
		}
		// Traefik goes on as if a file that is not there had not been named.
	}
	for i, folder := range append([]string{traefikOwnFolder}, s.folders.Look...) {
		for _, ending := range []string{".toml", ".yaml", ".yml"} {
			file := path.Join(folder, "traefik"+ending)
			if static, dynamic := traefikTextsIn(root, s.folders.Started, []string{file}, nil); len(static) > 0 {
				return TraefikRead{static: static, dynamic: dynamic, Alone: i > 0}
			}
		}
	}
	read := TraefikRead{given: s.given}
	if path.IsAbs(s.from) {
		read.dynamic = proxyFileOrFolder(root, s.from)
	}
	return read
}

// Options gives the TLS options, and whether all of Traefik's entry points take connections
// from this machine only. Those on the command line are never taken for local.
func (r TraefikRead) Options() (options []TraefikOption, localOnly bool) {
	for _, one := range r.given {
		options = append(options, TraefikOption{Path: CommandLine, Onward: true,
			Name: strings.Replace(one.Name, ".tls.", ".", 1), Values: strings.Split(one.Value, ",")})
	}
	return append(options, optionsIn(append(slices.Clone(r.static), r.dynamic...))...), traefikLocalOnly(r.static)
}

// Traefiks gives how each running Traefik was started.
func (n Named) Traefiks() []*TraefikStart {
	starts := []*TraefikStart{}
	for _, start := range n[Traefik.Name] {
		starts = append(starts, start.traefik)
	}
	return starts
}
