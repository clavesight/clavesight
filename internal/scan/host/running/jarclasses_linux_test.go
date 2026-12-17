//go:build linux

package running

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

// writeJar makes a jar with a manifest at dir/name.
func writeJar(t *testing.T, dir, name, manifest string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	archive := zip.NewWriter(file)
	entry, err := archive.Create("META-INF/MANIFEST.MF")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = entry.Write([]byte(manifest))
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
}

// jarClasses finds the jar in the process's own root, or from its working
// folder, and a ".." in the name cannot lead out of them.
func TestJarClasses(t *testing.T) {
	process := t.TempDir() // stands for /proc/<pid>
	manifest := "Main-Class: org.springframework.boot.loader.launch.JarLauncher\n"
	writeJar(t, filepath.Join(process, "root", "srv"), "app.jar", manifest)
	writeJar(t, filepath.Join(process, "cwd"), "local.jar", manifest)
	// A jar outside the process's folders must not be reached with "..".
	writeJar(t, filepath.Dir(process), "outside.jar", "Main-Class: wrong.Class\n")

	for _, arg := range []string{"/srv/app.jar", "local.jar", "../local.jar"} {
		got := jarClasses(process, []string{"java", "-jar", arg})
		if len(got) != 1 || got[0] != "org.springframework.boot.loader.launch.JarLauncher" {
			t.Errorf("%s: got %q", arg, got)
		}
	}
	for _, arg := range []string{"/../outside.jar", "../../outside.jar", "missing.jar"} {
		if got := jarClasses(process, []string{"java", "-jar", arg}); len(got) != 0 {
			t.Errorf("%s: reached %q", arg, got)
		}
	}
	if jarClasses(process, []string{"java"}) != nil {
		t.Error("no -jar")
	}
}
