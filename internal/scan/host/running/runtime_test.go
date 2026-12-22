package running

import "testing"

func TestJavaSettings(t *testing.T) {
	cases := []struct {
		name      string
		values    map[string]string
		arguments []string
		groups    string
		file      string
		replaces  bool
	}{
		{name: "command line", arguments: []string{"java", "-Djdk.tls.namedGroups=x25519", "Main"}, groups: "x25519"},
		{name: "the program's own arguments", arguments: []string{"java", "-jar", "a.jar", "-Djdk.tls.namedGroups=x25519"}},
		{name: "after a class path", arguments: []string{"java", "-cp", "lib", "-Djdk.tls.namedGroups=x25519", "Main"}, groups: "x25519"},
		{name: "the command line beats JAVA_TOOL_OPTIONS", values: map[string]string{"JAVA_TOOL_OPTIONS": "-Djdk.tls.namedGroups=a"},
			arguments: []string{"java", "-Djdk.tls.namedGroups=b", "Main"}, groups: "b"},
		{name: "_JAVA_OPTIONS beats all", values: map[string]string{"_JAVA_OPTIONS": `"-Djdk.tls.namedGroups=c"`},
			arguments: []string{"java", "-Djdk.tls.namedGroups=b", "Main"}, groups: "c"},
		{name: "a security file", values: map[string]string{"JDK_JAVA_OPTIONS": "-Djava.security.properties=my.security -Djavax.net.ssl.keyStorePassword=hunter2"},
			file: "/srv/my.security"},
		{name: "a replacing one", arguments: []string{"java", "-Djava.security.properties==/etc/s", "Main"}, file: "/etc/s", replaces: true},
	}
	for _, c := range cases {
		process := Process{}
		javaSettings(&process, c.values, c.arguments, "/srv")
		if process.JavaNamedGroups != c.groups || process.JavaSecurityFile != c.file || process.JavaSecurityReplaces != c.replaces {
			t.Errorf("%s: groups %q, file %q, replaces %v", c.name, process.JavaNamedGroups, process.JavaSecurityFile, process.JavaSecurityReplaces)
		}
	}
}
