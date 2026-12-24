package java_test

import (
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/java"
	"github.com/clavesight/clavesight/internal/subject"
	javasubject "github.com/clavesight/clavesight/internal/subject/java"
)

// archiveOf writes a jar whose entries have these names, and no contents.
func archiveOf(t *testing.T, names ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.jar")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	w := zip.NewWriter(file)
	for _, name := range names {
		if _, err := w.Create(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// parts keeps the application components a finder adds to a CBOM.
type parts struct {
	subject.CBOM
	added    []subject.ApplicationComponent
	provides []string
}

func (p *parts) AddApplication(a subject.ApplicationComponent) string {
	p.added = append(p.added, a)
	return a.Ref
}
func (p *parts) ProvidesPostQuantumTLS(ref string) { p.provides = append(p.provides, ref) }

// TestLibrariesOfOneArchive checks that two libraries packed into one archive,
// both of unknown version, are two components of the CBOM: components with one
// reference are taken for one, and the second is lost.
func TestLibrariesOfOneArchive(t *testing.T) {
	report := &hostreport.Report{}
	file := archiveOf(t, "com/shop/org/bouncycastle/A.class", "com/shop/com/google/crypto/tink/B.class")
	if (java.Libraries{}).Recognise(report, "/opt/app.jar", file, &found{}) {
		t.Error("an archive that was read may still be something else too")
	}
	b := &parts{}
	javasubject.LibraryFinder{}.AddToCBOM(report, b)
	if len(b.added) != 2 || b.added[0].Ref == b.added[1].Ref {
		t.Fatalf("components %+v", b.added)
	}
}

// javaHome writes a Java installation under root.
func javaHome(t *testing.T, root, home string, release string) {
	t.Helper()
	program := "bin/java"
	if runtime.GOOS == "windows" {
		program = "bin/java.exe"
	}
	for name, text := range map[string]string{program: "", "lib/security/java.security": "security.provider.1=SUN\n", "release": release} {
		path := filepath.Join(root, home, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// searchAll offers every file under root to the installations' search.
func searchAll(t *testing.T, report *hostreport.Report, root string) {
	t.Helper()
	search := java.Installations{}.Search(report, root, &found{})
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		relative, _ := filepath.Rel(root, path)
		search.ByName(string(filepath.Separator)+relative, path, entry)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestSearchKeepsTheJDK checks that a Java 8 JDK, which has a whole JRE in its
// "jre" folder, is one installation however it is found.
func TestSearchKeepsTheJDK(t *testing.T) {
	root := t.TempDir()
	javaHome(t, root, "srv/jdk8", "JAVA_VERSION=\"1.8.0_481\"\n")
	javaHome(t, root, "srv/jdk8/jre", "JAVA_VERSION=\"1.8.0_481\"\n")
	javaHome(t, root, "srv/jre", "JAVA_VERSION=\"1.8.0_471\"\n") // a JRE of its own
	report := &hostreport.Report{}
	searchAll(t, report, root)
	paths := []string{}
	for _, j := range report.Java {
		paths = append(paths, filepath.ToSlash(j.Path))
	}
	if len(paths) != 2 || paths[0] != "/srv/jdk8" || paths[1] != "/srv/jre" {
		t.Errorf("found %v", paths)
	}
}

// TestCollectFindsAJavaHome checks that a scan lists the installation that
// JAVA_HOME names, by its JDK when it names the JRE inside one, and says when a
// version could not be read; and that the disk search then adds no second copy.
func TestCollectFindsAJavaHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a path under the test's folder has a drive letter there")
	}
	root := t.TempDir()
	javaHome(t, root, "srv/jdk8", "") // a release file that says nothing
	javaHome(t, root, "srv/jdk8/jre", "")
	javaHome(t, root, "usr/lib/jvm/java-21", "JAVA_VERSION=\"21.0.1\"\n")
	t.Setenv("JAVA_HOME", "/srv/jdk8/jre")
	report := &hostreport.Report{}
	java.Installations{}.Collect(report, root, nil)
	searchAll(t, report, root)
	got := []string{}
	for _, j := range report.Java {
		got = append(got, j.Path+"|"+j.Version+"|"+j.FoundBy)
	}
	if want := "/srv/jdk8||JAVA_HOME /usr/lib/jvm/java-21|21.0.1|Java folder"; strings.Join(got, " ") != want {
		t.Errorf("found %v, want %s", got, want)
	}
	if len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "version of the Java at /srv/jdk8") {
		t.Errorf("problems %v", report.Problems)
	}
	if !(javasubject.InstallationFinder{}).Present(report) || (javasubject.InstallationFinder{}).Present(&hostreport.Report{}) {
		t.Error("present")
	}
	if folders := (java.Installations{}).Folders(report); len(folders) != 2 || folders[0] != "/srv/jdk8" {
		t.Errorf("folders %v", folders)
	}
}

// TestSearchByName checks which files lead to an installation: a "java" in a
// "bin" folder, and nothing if it is not an installation after all.
func TestSearchByName(t *testing.T) {
	root := t.TempDir()
	javaHome(t, root, "srv/jdk", "JAVA_VERSION=\"21\"\n")
	for name, text := range map[string]string{"srv/jdk/sbin/java": "", "srv/jdk/bin/javac": "", "srv/tool/bin/java": "a program of that name"} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	report := &hostreport.Report{}
	searchAll(t, report, root)
	if len(report.Java) != 1 || filepath.ToSlash(report.Java[0].Path) != "/srv/jdk" || report.Java[0].ImageType != "JDK" || report.Java[0].FoundBy != "disk search" {
		t.Errorf("found %+v", report.Java)
	}
}

// TestSearchInsideAContainer checks that a Java inside a container is read as
// the container sees it, and its settings files are named by where they really
// are, so that the container's /etc is not taken for the machine's.
func TestSearchInsideAContainer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("containers' folders are Linux ones")
	}
	root := t.TempDir()
	layer := "/var/lib/docker/overlay2/abc/diff"
	javaHome(t, root, layer+"/opt/jdk", "JAVA_VERSION=\"21\"\n")
	report := &hostreport.Report{}
	searchAll(t, report, root)
	if len(report.Java) != 1 || report.Java[0].Path != layer+"/opt/jdk" ||
		strings.Join(report.Java[0].SettingsFiles, " ") != layer+"/opt/jdk/lib/security/java.security" {
		t.Errorf("found %+v", report.Java)
	}
}

// owners answers as a package manager does.
type owners struct {
	asked []string
}

func (o *owners) BaseSystemNote(string) string { return "" }
func (o *owners) Owner(path string) (subject.Owner, bool, error) {
	o.asked = append(o.asked, path)
	switch path {
	case "/usr/jdk/release":
		return subject.Owner{Name: "jdk", Package: &softwarereport.Package{Name: "jdk", Version: "21-1"}}, true, nil
	case "/opt/broken/release":
		return subject.Owner{}, false, errors.New("the package database is damaged")
	}
	return subject.Owner{}, false, nil
}

// TestFindOwners checks which file the package manager is asked about, and that
// only an installation it answered "nobody's" for is marked as one.
func TestFindOwners(t *testing.T) {
	report := &hostreport.Report{Java: []javareport.Installation{
		{Path: "/usr/jdk", VersionFrom: "/usr/jdk/release", SettingsFiles: []string{"/etc/java.security"}},
		{Path: "/opt/byhand", SettingsFiles: []string{"/opt/byhand/java.security", "/etc/more"}},
		{Path: "/opt/nothing"},
		{Path: "/opt/broken", VersionFrom: "/opt/broken/release"},
		{Path: "/c/jdk", VersionFrom: "/var/lib/docker/overlay2/abc/diff/opt/jdk/release"}}}
	lookup := &owners{}
	names := java.Installations{}.FindOwners(report, lookup)
	if want := "/usr/jdk/release /opt/byhand/java.security /opt/broken/release"; strings.Join(lookup.asked, " ") != want {
		t.Errorf("asked about %v", lookup.asked)
	}
	if len(names) != 1 || names[0] != "jdk" || report.Java[0].Package == nil || report.Java[0].NotFromPackage {
		t.Errorf("names %v, first %+v", names, report.Java[0])
	}
	for i, byHand := range []bool{false, true, false, false, false} {
		if report.Java[i].NotFromPackage != byHand {
			t.Errorf("%s: not from a package: %v", report.Java[i].Path, !byHand)
		}
	}
	if len(report.Problems) != 1 || report.Problems[0] != "the package database is damaged" {
		t.Errorf("problems %v", report.Problems)
	}
}

// TestRecogniseDescribesALibrary checks that what the archive says of itself
// reaches the report, with a package identifier only when all of it is known.
func TestRecogniseDescribesALibrary(t *testing.T) {
	report := &hostreport.Report{}
	for _, text := range []string{"groupId=org.bouncycastle\nartifactId=bcprov-jdk18on\nversion=1.87\n", "# made by hand\n\ngroupId=org.bouncycastle\nartifactId=bcprov-jdk18on\nno value\n"} {
		file := filepath.Join(t.TempDir(), "a.jar")
		data := zipOf(t, "META-INF/maven/org.bouncycastle/bcprov-jdk18on/pom.properties", text)
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		java.Libraries{}.Recognise(report, "/opt/a.jar", file, &found{})
	}
	if len(report.JavaLibraries) != 2 {
		t.Fatalf("libraries %+v", report.JavaLibraries)
	}
	full, part := report.JavaLibraries[0], report.JavaLibraries[1]
	if full.PURL != "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.87" || full.Artifact != "org.bouncycastle:bcprov-jdk18on" || part.PURL != "" || part.FoundInFile == nil {
		t.Errorf("libraries %+v", report.JavaLibraries)
	}
	if files := (java.Libraries{}).Files(report); len(files) != 4 || files[0] != "/opt/a.jar" {
		t.Errorf("files %v", files)
	}
	if !(javasubject.LibraryFinder{}).Present(report) || (javasubject.LibraryFinder{}).Present(&hostreport.Report{}) {
		t.Error("present")
	}
}

// zipOf is a zip file of one entry.
func zipOf(t *testing.T, name, text string) []byte {
	t.Helper()
	var data bytes.Buffer
	w := zip.NewWriter(&data)
	entry, err := w.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

// TestUnreadableSettingsAreAProblem: a Java whose settings could not be read is
// still listed, however it was found, and the report says so.
func TestUnreadableSettingsAreAProblem(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the places looked in are those of Linux")
	}
	for _, home := range []string{"/usr/lib/jvm/java-27", "/srv/jdk"} {
		root := t.TempDir()
		javaHome(t, root, home, "JAVA_VERSION=\"27\"\n")
		file := filepath.Join(root, home, "lib/security/java.security")
		if err := os.WriteFile(file, []byte("include /no/such/file\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		report := &hostreport.Report{}
		java.Installations{}.Collect(report, root, nil)
		searchAll(t, report, root)
		if len(report.Java) != 1 || len(report.Problems) == 0 || !strings.Contains(report.Problems[0], "could not read the Java settings in "+home) {
			t.Errorf("%s: found %+v, problems %v", home, report.Java, report.Problems)
		}
	}
}

// found counts what a finder tells the search.
type found struct{ unreadable int }

func (f *found) Note(subject.Topic, string) {}
func (f *found) Unreadable()                { f.unreadable++ }

// TestRecogniseCountsDamagedArchives checks an archive that is no archive is
// counted and taken, so the search stops with it.
func TestRecogniseCountsDamagedArchives(t *testing.T) {
	file := filepath.Join(t.TempDir(), "broken.jar")
	if err := os.WriteFile(file, []byte("not a zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &found{}
	if !(java.Libraries{}).Recognise(&hostreport.Report{}, "/x/broken.jar", file, f) || f.unreadable != 1 {
		t.Errorf("damaged archive: unreadable %d", f.unreadable)
	}
}

// TestOwnership checks the package manager is asked once for an archive,
// and the answer goes to every library inside it.
func TestOwnership(t *testing.T) {
	report := &hostreport.Report{JavaLibraries: []javareport.Library{ // two libraries in one archive, and one in another
		{Name: "Bouncy Castle", Artifact: "bcprov", Archive: "/opt/app.war", Inside: "WEB-INF/lib/bcprov.jar"},
		{Name: "Bouncy Castle", Artifact: "bcpkix", Archive: "/opt/app.war", Inside: "WEB-INF/lib/bcpkix.jar"},
		{Name: "Bouncy Castle", Artifact: "bctls", Archive: "/opt/tls.jar"},
	}}
	paths := java.Libraries{}.Paths(report)
	if len(paths) != 2 || paths[0] != "/opt/app.war" || paths[1] != "/opt/tls.jar" {
		t.Fatalf("paths %v", paths)
	}
	java.Libraries{}.SetPackage(report, "/opt/app.war", &softwarereport.Package{Name: "app"})
	if report.JavaLibraries[0].Package == nil || report.JavaLibraries[1].Package == nil || report.JavaLibraries[2].Package != nil {
		t.Errorf("packages %+v", report.JavaLibraries)
	}
}
