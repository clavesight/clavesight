package running

// The settings a program was started with, for the checks that asked for them
// (processreport.StartSetting). Nothing else is kept from an environment or a
// command line.

import (
	"io"
	"strings"
	"unicode"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
)

// StartSetting is a setting a check asks for; see package processreport.
type StartSetting = processreport.StartSetting

// maxSetting is the longest value kept.
const maxSetting = 4096

// environmentOpener gives a process's environment, and a function to call
// when it has been read.
type environmentOpener func() (io.Reader, func(), error)

// describeStart fills in the settings a process was started with. file is
// where its program can be read, and folder the folder it was started in ("" if
// not known). arguments gives its command line (on Windows a Java program's
// only); it is called only if a setting of this program's can be there.
func describeStart(process *Process, file string, arguments func() []string, open environmentOpener, anyCase bool, folder string, settings []StartSetting) {
	name := strings.ToLower(process.Program[strings.LastIndexAny(process.Program, `/\`)+1:])
	program := processreport.Program{Name: name, File: file, Files: process.Files,
		Java: process.JavaName != "" || strings.HasPrefix(name, "java")}
	used, variables := []StartSetting{}, []string{}
	for _, setting := range settings {
		if setting.UsedBy(program) {
			used = append(used, setting)
			variables = append(variables, setting.Variables...)
		}
	}
	values := map[string]string{}
	if len(variables) > 0 {
		environment, done, err := open()
		if err != nil {
			process.EnvironmentUnread = true
		} else {
			values = environmentValues(io.LimitReader(environment, maxEnvironment), anyCase, variables)
			done()
		}
	}
	for _, setting := range used {
		// A setting is shown its own variables and no others.
		start := processreport.Start{Variables: map[string]string{}, Folder: folder}
		for _, variable := range setting.Variables {
			if value, set := values[variable]; set {
				start.Variables[variable] = value
			}
		}
		if setting.Arguments {
			start.Arguments = arguments()
		}
		if value := cleanSetting(setting.Value(start)); value != "" {
			if process.Settings == nil {
				process.Settings = map[string]string{}
			}
			process.Settings[setting.Name] = value
		}
	}
}

// JavaOptions gives the arguments of a Java program that are for Java, which are those before the program's own: those
// after the class or jar are the program's, whatever they look like.
func JavaOptions(arguments []string) []string {
	options := []string{}
	for i := 1; i < len(arguments); i++ {
		argument := arguments[i]
		switch {
		case argument == "-jar" || argument == "-m" || argument == "--module" || strings.HasPrefix(argument, "--module="):
			return options
		case valueOptions[argument]: // javaname.go
			i++
		case strings.HasPrefix(argument, "@"):
			// A file with more options, which is not read: it can hold the
			// program's own arguments too, passwords among them.
		case !strings.HasPrefix(argument, "-"):
			return options
		default:
			options = append(options, argument)
		}
	}
	return options
}

// cleanSetting keeps a setting of a sensible length with no control
// characters, or nothing.
func cleanSetting(value string) string {
	if len(value) > maxSetting || strings.ContainsFunc(value, unicode.IsControl) {
		return ""
	}
	return value
}
