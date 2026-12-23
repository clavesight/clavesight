package running

// What a Java program is called, for a person reading the report. Every Java
// program is the same file ("java"), so the name has to come from how it was
// started. In order, the first that works:
//
//  1. a server Clavesight knows (javaApplications): "Tomcat";
//  2. the product name in the manifest of the program's own jar (the one
//     named after -jar, or the one that holds the main class): "Apache Kafka";
//  3. that jar's file name without its version: "payroll-service";
//  4. the main class: "kafka.Kafka".
//
// The title of a library on the classpath is never used: "Apache Ant" in
// ant-jsch.jar names the library, not the program. As everywhere here, the
// command line itself is read, looked at and dropped (it can hold
// passwords): only the name and the file it came from are kept.

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// Where a Java program's name came from (Process.JavaSource).
const (
	NameFromServer   = "known server"
	NameFromManifest = "jar manifest"
	NameFromFile     = "jar file name"
	NameFromClass    = "main class"
)

// maxClasspathJars is the most jars looked in for the one that holds the
// main class, so that a huge classpath cannot make the scan slow.
const maxClasspathJars = 300

// javaName is what a Java program is called and where that came from.
type javaName struct {
	name   string // "Apache Kafka"
	source string // one of the NameFrom constants
	path   string // the file or folder the name came from: a jar, or a server's home
}

// javaFiles turns a path as the program sees it into one that can be read
// here, "" if it cannot be (a relative path where the program's folder is
// not known).
type javaFiles func(path string) string

// sameFile is a javaFiles for a program that shares this machine's file
// system and whose folder is not known: full paths only.
func sameFile(path string) string {
	if processreport.Absolute(path) {
		return filepath.Clean(path)
	}
	return ""
}

// nameJavaProgram works out what a Java program is called from its command
// line. application and home are the known server it is, if it is one.
func nameJavaProgram(args []string, application, home string, files javaFiles) javaName {
	if application != "" {
		return javaName{application, NameFromServer, home}
	}
	if jar := jarArgument(args); jar != "" {
		return nameOfJar(jar, files(jar), "")
	}
	class, classpath := mainClass(args), classpathOf(args)
	if class == "" {
		return javaName{}
	}
	for _, jar := range classpathJars(classpath, files) {
		if jarHasClass(files(jar), class) {
			return nameOfJar(jar, files(jar), class)
		}
	}
	return javaName{class, NameFromClass, ""}
}

// nameOfJar names a program from its jar: the manifest's product name, or
// else the file name. readable is where the jar can be read ("" if it
// cannot), class the main class the name is for, if the jar was found by it.
func nameOfJar(jar, readable, class string) javaName {
	if readable != "" {
		if title := manifestTitle(readable, class); title != "" {
			return javaName{title, NameFromManifest, jar}
		}
	}
	if name := tidyJarName(jar); name != "" {
		return javaName{name, NameFromFile, jar}
	}
	return javaName{class, NameFromClass, jar}
}

// manifestTitleKeys are the manifest entries that hold a product's name,
// most useful first.
var manifestTitleKeys = []string{"Application-Name", "Implementation-Title", "Bundle-Name"}

// manifestTitle reads a jar's product name, "" if it has none that a person
// could read. class is the main class, which a title that is only a package
// name would repeat.
func manifestTitle(file, class string) string {
	attributes := readManifestAttributes(file)
	for _, key := range manifestTitleKeys {
		if title := strings.TrimSpace(attributes[key]); readableTitle(title, class) {
			return title
		}
	}
	return ""
}

// readableTitle says whether a manifest title is a name: not empty, not an
// unexpanded build variable ("${project.name}"), and not a package or class
// name ("org.apache.tools.ant"), which says nothing a file name does not.
func readableTitle(title, class string) bool {
	switch {
	case title == "", strings.Contains(title, "${"), title == class:
		return false
	case !strings.Contains(title, " ") && strings.Count(title, ".") >= 2:
		return false
	}
	return len(title) <= 80
}

// readManifestAttributes reads the main section of a jar's manifest: the
// lines up to the first blank one, with those cut at 72 bytes joined.
func readManifestAttributes(file string) map[string]string {
	archive, err := regularfile.OpenZip(file)
	if err != nil {
		return nil
	}
	defer archive.Close()
	for _, entry := range archive.File {
		if entry.Name != "META-INF/MANIFEST.MF" {
			continue
		}
		handle, err := entry.Open()
		if err != nil {
			return nil
		}
		defer handle.Close()
		data, err := io.ReadAll(io.LimitReader(handle, maxManifest))
		if err != nil {
			return nil
		}
		return manifestAttributes(string(data))
	}
	return nil
}

// manifestAttributes parses the main section of a manifest.
func manifestAttributes(manifest string) map[string]string {
	attributes := map[string]string{}
	text := strings.ReplaceAll(strings.ReplaceAll(manifest, "\r\n", "\n"), "\n ", "")
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			break
		}
		if key, value, found := strings.Cut(line, ": "); found {
			attributes[key] = value
		}
	}
	return attributes
}

// versionSuffix is a version at the end of a jar's name: "-2.4.1", "_1.0-SNAPSHOT".
var versionSuffix = regexp.MustCompile(`[-_]v?\d[\w.-]*$`)

// tidyJarName turns a jar's path into a name: its file name without the
// extension or the version.
func tidyJarName(jar string) string {
	name := jar[strings.LastIndexAny(jar, `/\`)+1:]
	for _, extension := range []string{".jar", ".war", ".ear"} {
		// Compared by bytes at the end: lower-casing the whole name can change
		// its length, and so where the extension starts.
		if at := len(name) - len(extension); at >= 0 && strings.EqualFold(name[at:], extension) {
			name = name[:at]
			break
		}
	}
	if tidy := versionSuffix.ReplaceAllString(name, ""); tidy != "" {
		name = tidy
	}
	return name
}

// valueOptions are the java options that take their value as the next
// argument, which so must not be taken for the main class.
var valueOptions = map[string]bool{
	"-cp": true, "-classpath": true, "--class-path": true, "-p": true, "--module-path": true,
	"--upgrade-module-path": true, "--add-modules": true, "--limit-modules": true,
	"--add-exports": true, "--add-opens": true, "--add-reads": true, "--patch-module": true,
	"--enable-native-access": true, "-m": true, "--module": true,
}

// mainClass gives the class (or module) a command line starts, the first
// argument that is not an option, an option's value or a file of options
// ("@file", which may name the class: it is not read). "" if there is none
// or the program was started with -jar.
func mainClass(args []string) string {
	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-jar":
			return ""
		case arg == "-m" || arg == "--module":
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		case strings.HasPrefix(arg, "--module="):
			return strings.TrimPrefix(arg, "--module=")
		case valueOptions[arg]:
			i++
		case strings.HasPrefix(arg, "-"), strings.HasPrefix(arg, "@"), arg == "":
			// "@file" is a file with more options, not a class.
		default:
			return arg
		}
	}
	return ""
}

// classpathOf gives the class path of a command line, "" if it has none.
func classpathOf(args []string) string {
	for i, arg := range args {
		switch {
		case (arg == "-cp" || arg == "-classpath" || arg == "--class-path") && i+1 < len(args):
			return args[i+1]
		case strings.HasPrefix(arg, "--class-path="):
			return strings.TrimPrefix(arg, "--class-path=")
		}
	}
	return ""
}

// classpathJars lists the jars a class path names, in order: each entry, and
// for an entry that ends in "*", the jars in that folder.
func classpathJars(classpath string, files javaFiles) []string {
	jars := []string{}
	for _, entry := range filepath.SplitList(classpath) {
		if len(jars) >= maxClasspathJars {
			break
		}
		if folder, wildcard := strings.CutSuffix(entry, "*"); wildcard {
			if readable := files(strings.TrimRight(folder, `/\`)); readable != "" {
				names, _ := os.ReadDir(readable)
				for _, name := range names {
					if lower := strings.ToLower(name.Name()); !name.IsDir() && strings.HasSuffix(lower, ".jar") && len(jars) < maxClasspathJars {
						jars = append(jars, strings.TrimRight(folder, `/\`)+"/"+name.Name())
					}
				}
			}
			continue
		}
		if strings.HasSuffix(strings.ToLower(entry), ".jar") {
			jars = append(jars, entry)
		}
	}
	return jars
}

// jarHasClass says whether a jar has the class: its zip index is read, not
// the class. A jar that cannot be read (or "") has none.
func jarHasClass(file, class string) bool {
	if file == "" {
		return false
	}
	archive, err := regularfile.OpenZip(file)
	if err != nil {
		return false
	}
	defer archive.Close()
	wanted := strings.ReplaceAll(class, ".", "/") + ".class"
	for _, entry := range archive.File {
		if entry.Name == wanted {
			return true
		}
	}
	return false
}
