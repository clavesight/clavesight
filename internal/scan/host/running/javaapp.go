package running

// Which Java server a "java" process is. Every one is the same program, so
// only its command line tells Tomcat from Kafka. The command line can hold
// passwords (-Djavax.net.ssl.keyStorePassword=...), so it is read, looked at
// and dropped: only the kind of server and its home folder are kept.

import (
	"io"
	"path"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// javaApplications say what to look for in a command line, in order. main
// is the class a server starts from, or a word of its command; home are the
// system properties that give the folder its configuration is under, the
// first found being used.
var javaApplications = []struct {
	name  string
	main  []string
	home  []string
	other []string // other words that settle it
}{
	{name: "Tomcat", main: []string{"org.apache.catalina.startup.Bootstrap"}, home: []string{"catalina.base", "catalina.home"}},
	{name: "Jetty", main: []string{"org.eclipse.jetty.start.Main", "org.eclipse.jetty.xml.XmlConfiguration"}, home: []string{"jetty.base", "jetty.home"}},
	// Spring Boot and Quarkus (Keycloak runs on Quarkus) start from a
	// launcher class, named on the command line or in the jar's manifest.
	{name: "Spring Boot", main: []string{
		"org.springframework.boot.loader.JarLauncher", "org.springframework.boot.loader.launch.JarLauncher",
		"org.springframework.boot.loader.WarLauncher", "org.springframework.boot.loader.launch.WarLauncher",
		"org.springframework.boot.loader.PropertiesLauncher", "org.springframework.boot.loader.launch.PropertiesLauncher"}},
	{name: "Quarkus", main: []string{"io.quarkus.bootstrap.runner.QuarkusEntryPoint"}},
	{name: "Elasticsearch", main: []string{"org.elasticsearch.bootstrap.Elasticsearch"}, home: []string{"es.path.home"}},
	{name: "OpenSearch", main: []string{"org.opensearch.bootstrap.OpenSearch"}, home: []string{"opensearch.path.home"}},
	{name: "WildFly", main: []string{"org.jboss.as.standalone", "org.wildfly.core.standalone"}, other: []string{"jboss-modules.jar"}, home: []string{"jboss.server.base.dir", "jboss.home.dir"}},
}

// javaApplication tells which server a command line (its arguments, as the
// program was started with them) is, and its home folder.
func javaApplication(args []string) (name, home string) {
	for _, application := range javaApplications {
		if !mentions(args, application.main) && !mentions(args, application.other) {
			continue
		}
		return application.name, propertyValue(args, application.home)
	}
	return "", ""
}

// splitCommand splits a /proc/<pid>/cmdline, whose arguments end with a NUL.
func splitCommand(text string) []string {
	return strings.Split(strings.TrimRight(text, "\x00"), "\x00")
}

// propertyValue gives the first of the system properties (-Dname=value) found
// in the arguments whose value is a full path, "" if none.
func propertyValue(args, properties []string) string {
	for _, property := range properties {
		for _, arg := range args {
			// "-Dname=value", or for Jetty's start.jar a bare "name=value".
			value, found := strings.CutPrefix(arg, "-D"+property+"=")
			if !found {
				value, found = strings.CutPrefix(arg, property+"=")
			}
			if found && absolute(value) {
				return value
			}
		}
	}
	return ""
}

// absolute says whether a path is a full one on Linux or Windows ("C:\app",
// "C:/app", or a network path "\\\\host\\share").
func absolute(name string) bool {
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, `\\`) {
		return true
	}
	return len(name) >= 3 && name[1] == ':' && (name[2] == '\\' || name[2] == '/') &&
		(name[0] >= 'A' && name[0] <= 'Z' || name[0] >= 'a' && name[0] <= 'z')
}

// jarArgument gives the file named after -jar, "" if there is none.
func jarArgument(args []string) string {
	for i, arg := range args {
		if arg == "-jar" && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// manifestClasses reads the classes a jar's manifest starts from: its
// Main-Class and, for a Spring Boot jar, its Start-Class. A manifest's lines
// are cut at 72 bytes, the rest continuing on a line that starts with a space.
func manifestClasses(manifest string) []string {
	classes := []string{}
	text := strings.ReplaceAll(strings.ReplaceAll(manifest, "\r\n", "\n"), "\n ", "")
	for _, line := range strings.Split(text, "\n") {
		for _, key := range []string{"Main-Class: ", "Start-Class: "} {
			if class, found := strings.CutPrefix(line, key); found {
				classes = append(classes, strings.TrimSpace(class))
			}
		}
	}
	return classes
}

// applicationOfClasses says which server starts from one of the classes.
func applicationOfClasses(classes []string) (name, home string) {
	return javaApplication(classes)
}

// startsFromJar says whether a kind of server keeps its settings by the jar it
// was started from (java -jar), so that the jar is its home.
func startsFromJar(application string) bool {
	return application == "Spring Boot" || application == "Quarkus"
}

// jarHome gives the jar a Spring Boot or Quarkus program was started from, as a full
// path in the program's own file system, which is where its settings are
// looked for. cwd is the program's working folder, "" if not known (a jar
// named by a relative path is then not followed). "" for another program.
func jarHome(application string, args []string, cwd string) string {
	if !startsFromJar(application) {
		return ""
	}
	jar := jarArgument(args)
	if jar != "" && !absolute(jar) && absolute(cwd) {
		jar = cwd + "/" + jar
	}
	if strings.HasPrefix(jar, "/") {
		return path.Clean(jar)
	}
	if !absolute(jar) {
		return ""
	}
	return jar
}

// mentions says whether any argument is, or ends with, one of the words.
func mentions(args, words []string) bool {
	for _, arg := range args {
		for _, word := range words {
			if arg == word || strings.HasSuffix(arg, "/"+word) {
				return true
			}
		}
	}
	return false
}

// maxCommandLine and maxManifest are the most of a command line, and of a
// jar's manifest, that is read.
const (
	maxCommandLine = 64 << 10
	maxManifest    = 64 << 10
)

// readJarClasses reads the classes a jar file's manifest starts from; none
// if it cannot be read as a jar.
func readJarClasses(file string) []string {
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
		return manifestClasses(string(data))
	}
	return nil
}

// tomcatService gives the name of the Windows service a Tomcat program was
// started for, from its arguments ("//RS//Tomcat10": run the service), and ""
// if it was not.
func tomcatService(args []string) string {
	for _, arg := range args {
		for _, prefix := range []string{"//RS//", "//TS//"} {
			if name, found := strings.CutPrefix(arg, prefix); found && name != "" {
				return name
			}
		}
	}
	return ""
}

// isTomcatProgram says whether a program's file name is the one Apache's
// Windows service wrapper is installed as: tomcat10.exe, tomcat9w.exe...
func isTomcatProgram(name string) bool {
	name = strings.ToLower(name)
	name, found := strings.CutSuffix(name, ".exe")
	if !found || !strings.HasPrefix(name, "tomcat") {
		return false
	}
	rest := strings.TrimSuffix(strings.TrimPrefix(name, "tomcat"), "w")
	for _, r := range rest {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
