package running

// The settings a program is started with that override the files the scan
// reads:
//
//	GODEBUG       a Go program's settings
//	OPENSSL_CONF  the configuration file of a program that uses OpenSSL
//	Java          -Djdk.tls.namedGroups and -Djava.security.properties, from
//	              the command line or JAVA_TOOL_OPTIONS, JDK_JAVA_OPTIONS and
//	              _JAVA_OPTIONS
//
// Nothing else is kept from an environment or a command line.

import (
	"io"
	"path"
	"strings"
	"unicode"
)

const (
	namedGroupsProperty  = "jdk.tls.namedGroups"
	securityFileProperty = "java.security.properties"
	// maxSetting is the longest value kept of a setting that is not GODEBUG.
	maxSetting = 4096
)

// The variables Java reads options from. The order they apply in is in
// javaSettings.
var javaVariables = []string{"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"}

// environmentOpener gives a process's environment, and a function to call
// when it has been read.
type environmentOpener func() (io.Reader, func(), error)

// describeRuntime fills in a process's run-time settings. program is where
// its file can be read, arguments its command line (only used for Java), and
// folder the folder it was started in, for relative file names ("" if not
// known).
func describeRuntime(process *Process, program string, arguments []string, open environmentOpener, anyCase bool, folder string) {
	name := strings.ToLower(process.Program[strings.LastIndexAny(process.Program, `/\`)+1:])
	java := process.JavaName != "" || strings.HasPrefix(name, "java")
	wanted := []string{}
	isGo := isGoFile(program)
	if isGo {
		wanted = append(wanted, "GODEBUG")
	}
	if java {
		wanted = append(wanted, javaVariables...)
	}
	if usesOpenSSL(name, process.Files) {
		wanted = append(wanted, "OPENSSL_CONF")
	}
	values := map[string]string{}
	if len(wanted) > 0 {
		environment, done, err := open()
		if err != nil {
			process.EnvironmentUnread = true
		} else {
			values = environmentValues(io.LimitReader(environment, maxEnvironment), anyCase, wanted)
			done()
		}
	}
	if isGo {
		process.GODEBUG = cleanGODEBUG(values["GODEBUG"])
	}
	process.OpenSSLConf = fullName(cleanSetting(values["OPENSSL_CONF"]), folder)
	if java {
		javaSettings(process, values, arguments, folder)
	}
}

// usesOpenSSL says whether a program reads OpenSSL's configuration: it has
// libcrypto loaded, or is Node.js, which has OpenSSL built in.
func usesOpenSSL(name string, files []string) bool {
	if name == "node" || name == "node.exe" {
		return true
	}
	for _, file := range files {
		if strings.HasPrefix(strings.ToLower(file[strings.LastIndexAny(file, `/\`)+1:]), "libcrypto") {
			return true
		}
	}
	return false
}

// javaSettings keeps the two properties from a Java program's options. They
// apply in this order, a later one winning: JAVA_TOOL_OPTIONS,
// JDK_JAVA_OPTIONS, the command line, _JAVA_OPTIONS.
func javaSettings(process *Process, values map[string]string, arguments []string, folder string) {
	options := strings.Fields(values["JAVA_TOOL_OPTIONS"])
	options = append(options, strings.Fields(values["JDK_JAVA_OPTIONS"])...)
	options = append(options, virtualMachineOptions(arguments)...)
	options = append(options, strings.Fields(values["_JAVA_OPTIONS"])...)
	for _, option := range options {
		option = strings.Trim(option, `"'`)
		if value, ok := strings.CutPrefix(option, "-D"+namedGroupsProperty+"="); ok {
			process.JavaNamedGroups = cleanSetting(value)
		}
		if value, ok := strings.CutPrefix(option, "-D"+securityFileProperty+"="); ok {
			// "==file" replaces java.security instead of adding to it.
			value, replaces := strings.CutPrefix(value, "=")
			value = strings.TrimPrefix(value, "file:")
			process.JavaSecurityFile, process.JavaSecurityReplaces = fullName(cleanSetting(value), folder), replaces
		}
	}
}

// virtualMachineOptions gives the arguments before the program's own: those
// after the class or jar are the program's, whatever they look like.
func virtualMachineOptions(arguments []string) []string {
	options := []string{}
	for i := 1; i < len(arguments); i++ {
		argument := arguments[i]
		switch {
		case argument == "-jar" || argument == "-m" || argument == "--module":
			return options
		case valueOptions[argument]: // javaname.go
			i++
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

// fullName makes a relative file name full, if the folder is known.
func fullName(name, folder string) string {
	if name == "" || folder == "" || absolute(name) {
		return name
	}
	return path.Join(folder, name)
}
