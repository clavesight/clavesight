package running

import "testing"

func TestJavaApplication(t *testing.T) {
	for _, test := range []struct {
		args       []string
		name, home string
	}{
		{[]string{"/usr/bin/java", "-Dcatalina.base=/var/lib/tomcat", "-Dcatalina.home=/usr/share/tomcat", "org.apache.catalina.startup.Bootstrap", "start"}, "Tomcat", "/var/lib/tomcat"},
		{[]string{"java", "-Dcatalina.home=/opt/tomcat", "-classpath", "/opt/tomcat/bin/bootstrap.jar", "org.apache.catalina.startup.Bootstrap"}, "Tomcat", "/opt/tomcat"},
		{[]string{"java", "-Djetty.home=/opt/jetty", "-jar", "/opt/jetty/start.jar", "org.eclipse.jetty.start.Main"}, "Jetty", "/opt/jetty"},
		{[]string{"java", "-Djboss.home.dir=/opt/wildfly", "-jar", "/opt/wildfly/jboss-modules.jar"}, "WildFly", "/opt/wildfly"},
		{[]string{"java", "-Dcatalina.base=relative", "org.apache.catalina.startup.Bootstrap"}, "Tomcat", ""},
		{[]string{"java", "-jar", "kafka.jar", "kafka.Kafka"}, "", ""},
		{nil, "", ""},
	} {
		if name, home := javaApplication(test.args); name != test.name || home != test.home {
			t.Errorf("%q: got %q %q, want %q %q", test.args, name, home, test.name, test.home)
		}
	}
	// A password in the command line is not kept: only name and home are.
	name, home := javaApplication([]string{"java", "-Djavax.net.ssl.keyStorePassword=secret", "-Dcatalina.base=/srv/t", "org.apache.catalina.startup.Bootstrap"})
	if name != "Tomcat" || home != "/srv/t" {
		t.Errorf("got %q %q", name, home)
	}
}

func FuzzJavaApplication(f *testing.F) {
	f.Add("java\x00-Dcatalina.base=/x\x00org.apache.catalina.startup.Bootstrap")
	f.Fuzz(func(t *testing.T, text string) { javaApplication(splitCommand(text)) })
}
