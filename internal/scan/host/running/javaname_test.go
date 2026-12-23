package running

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

// writeNamedJar makes a jar with the given manifest text ("" for none) and class files.
func writeNamedJar(t *testing.T, file, manifest string, classes ...string) {
	t.Helper()
	handle, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close()
	archive := zip.NewWriter(handle)
	add := func(name, content string) {
		w, err := archive.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(content))
	}
	if manifest != "" {
		add("META-INF/MANIFEST.MF", manifest)
	}
	for _, class := range classes {
		add(class, "x")
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestNameJavaProgram(t *testing.T) {
	dir := t.TempDir()
	libs := filepath.Join(dir, "libs")
	os.MkdirAll(libs, 0o755)
	// A library with a product title, and the jar that holds the program's main class.
	writeNamedJar(t, filepath.Join(libs, "ant-jsch-1.10.15.jar"), "Manifest-Version: 1.0\nImplementation-Title: Apache Ant\n\n", "org/apache/tools/ant/Main.class")
	writeNamedJar(t, filepath.Join(libs, "kafka_2.13-3.9.0.jar"), "Manifest-Version: 1.0\nImplementation-Title: Apache Kafka\n\n", "kafka/Kafka.class")
	writeNamedJar(t, filepath.Join(libs, "plain-1.0.jar"), "", "plain/Main.class")
	pay := filepath.Join(dir, "payroll-service-2.4.1.jar")
	writeNamedJar(t, pay, "", "Main.class")
	suite := filepath.Join(dir, "suite.jar")
	writeNamedJar(t, suite, "Manifest-Version: 1.0\nApplication-Name: Payroll Suite\n\n", "Main.class")
	packaged := filepath.Join(dir, "tool-3.jar")
	writeNamedJar(t, packaged, "Manifest-Version: 1.0\nImplementation-Title: org.example.tool\n\n", "Main.class")

	for name, c := range map[string]struct {
		args        []string
		application string
		want        javaName
	}{
		"known server":             {[]string{"java", "-cp", "x", "org.apache.catalina.startup.Bootstrap"}, "Tomcat", javaName{"Tomcat", NameFromServer, "/opt/tomcat"}},
		"manifest":                 {[]string{"java", "-jar", suite}, "", javaName{"Payroll Suite", NameFromManifest, suite}},
		"file name":                {[]string{"java", "-Xmx1g", "-jar", pay}, "", javaName{"payroll-service", NameFromFile, pay}},
		"package title is no name": {[]string{"java", "-jar", packaged}, "", javaName{"tool", NameFromFile, packaged}},
		"class path wildcard": {[]string{"java", "-Dx=y", "-cp", libs + "/*", "kafka.Kafka", "config/server.properties"}, "",
			javaName{"Apache Kafka", NameFromManifest, libs + "/kafka_2.13-3.9.0.jar"}},
		"a library's title is not used": {[]string{"java", "-classpath", libs + "/ant-jsch-1.10.15.jar" + string(os.PathListSeparator) + libs + "/plain-1.0.jar", "plain.Main"}, "",
			javaName{"plain", NameFromFile, libs + "/plain-1.0.jar"}},
		"class in no jar": {[]string{"java", "-cp", dir, "com.example.App"}, "", javaName{"com.example.App", NameFromClass, ""}},
		"module":          {[]string{"java", "--module-path", "mods", "-m", "app.main/app.Main"}, "", javaName{"app.main/app.Main", NameFromClass, ""}},
		"nothing":         {[]string{"java"}, "", javaName{}},
	} {
		home := ""
		if c.application != "" {
			home = "/opt/tomcat"
		}
		if got := nameJavaProgram(c.args, c.application, home, sameFile); got != c.want {
			t.Errorf("%s: got %+v, want %+v", name, got, c.want)
		}
	}
}

func TestMainClass(t *testing.T) {
	for args, want := range map[string]string{
		"java -cp a:b Main":                    "Main",
		"java -Xmx1g -Dx=y p.Main arg":         "p.Main",
		"java @options -Dx=y p.Main @arg":      "p.Main",
		"java @options":                        "",
		"java --class-path=a p.Main":           "p.Main",
		"java -jar app.jar":                    "",
		"java --add-opens java.base/x=ALL p.M": "p.M",
		"java --module=m/p.Main":               "m/p.Main",
		"java":                                 "",
	} {
		fields := splitWords(args)
		if got := mainClass(fields); got != want {
			t.Errorf("mainClass(%q) = %q, want %q", args, got, want)
		}
	}
}

func splitWords(s string) []string {
	words := []string{}
	word := ""
	for _, r := range s + " " {
		if r == ' ' {
			if word != "" {
				words = append(words, word)
			}
			word = ""
			continue
		}
		word += string(r)
	}
	return words
}

func TestTidyJarName(t *testing.T) {
	for jar, want := range map[string]string{
		"/opt/app/payroll-service-2.4.1.jar": "payroll-service",
		"kafka_2.13-3.9.0.jar":               "kafka",
		"log4j-core-2.17.1.jar":              "log4j-core",
		"app.war":                            "app",
		"C:\\apps\\Shop-1.0-SNAPSHOT.JAR":    "Shop",
		"2024.jar":                           "2024",
	} {
		if got := tidyJarName(jar); got != want {
			t.Errorf("tidyJarName(%q) = %q, want %q", jar, got, want)
		}
	}
}

func TestReadableTitle(t *testing.T) {
	for title, want := range map[string]bool{
		"Apache Kafka": true, "kafka-clients": true, "Mozilla Rhino 1.7.14": true,
		"": false, "${project.name}": false, "org.apache.tools.ant": false,
	} {
		if got := readableTitle(title, "main.Class"); got != want {
			t.Errorf("readableTitle(%q) = %v", title, got)
		}
	}
	if readableTitle("main.Class", "main.Class") {
		t.Error("the main class is not a title")
	}
}

// FuzzNameJavaProgram: any command line gives a name or none, and never panics.
func FuzzNameJavaProgram(f *testing.F) {
	f.Add("java\x00-jar\x00/nonexistent.jar")
	f.Add("java\x00-cp\x00/tmp/*\x00a.B")
	f.Fuzz(func(t *testing.T, line string) {
		nameJavaProgram(splitCommand(line), "", "", sameFile)
	})
}
