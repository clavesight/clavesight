package running

// Which Java server a "java" process is. Every one is the same program, so
// only its command line tells Tomcat from Kafka. The command line can hold
// passwords (-Djavax.net.ssl.keyStorePassword=...), so it is read, looked at
// and dropped: only the kind of server and its home folder are kept.

import "strings"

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
	// Spring Boot and Quarkus (which Keycloak is built on) start from a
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
		for _, property := range application.home {
			for _, arg := range args {
				if value, found := strings.CutPrefix(arg, "-D"+property+"="); found && strings.HasPrefix(value, "/") {
					return application.name, value
				}
			}
		}
		return application.name, ""
	}
	return "", ""
}

// splitCommand splits a /proc/<pid>/cmdline, whose arguments end with a NUL.
func splitCommand(text string) []string {
	return strings.Split(strings.TrimRight(text, "\x00"), "\x00")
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
