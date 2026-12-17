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
