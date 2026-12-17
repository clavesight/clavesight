package serviceconf

import (
	"archive/zip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// springJar makes a jar at /srv/app/app.jar inside a new root, holding the
// files given (names inside BOOT-INF/classes/), and returns the root. The
// files next to the jar are written by the test.
func springJar(t *testing.T, inside map[string][]byte) string {
	t.Helper()
	root := t.TempDir()
	folder := filepath.Join(root, "srv/app")
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(filepath.Join(folder, "app.jar"))
	if err != nil {
		t.Fatal(err)
	}
	archive := zip.NewWriter(file)
	for name, data := range inside {
		w, _ := archive.Create("BOOT-INF/classes/" + name)
		w.Write(data)
	}
	archive.Close()
	file.Close()
	return root
}

func testStore(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("../certread/testdata/java-aes.p12") // "changeit": shop and blog
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestSpringBootProperties(t *testing.T) {
	root := springJar(t, map[string][]byte{"keystore.p12": testStore(t),
		"application.properties": []byte("server.port=8443\nserver.ssl.key-store=classpath:keystore.p12\nserver.ssl.key-store-password=changeit\n")})
	if got := describe(SpringBootPorts(root, "/srv/app/app.jar")); !reflect.DeepEqual(got, []string{"8443: shop.example.com blog.example.com"}) {
		t.Errorf("got %q", got)
	}
}

func TestSpringBootYAMLAndFileNextToJar(t *testing.T) {
	root := springJar(t, map[string][]byte{"application.yml": []byte("server:\n  port: 8080\n")})
	// The file next to the jar wins over the jar's, and relaxed names work.
	write(t, root, "/srv/app/config/application.yml", `
# a comment
server:
  port: ${APP_PORT:7443}
  ssl:
    keyStore: file:/srv/app/store.p12   # trailing comment
    key_store_password: "changeit"
---
server:
  port: 1
`)
	write(t, root, "/srv/app/store.p12", string(testStore(t)))
	if got := describe(SpringBootPorts(root, "/srv/app/app.jar")); !reflect.DeepEqual(got, []string{"7443: shop.example.com blog.example.com"}) {
		t.Errorf("got %q", got)
	}
}

func TestSpringBootBundle(t *testing.T) {
	root := springJar(t, nil)
	write(t, root, "/srv/app/application.properties", "server.port=9443\nserver.ssl.bundle=web-bundle\nspring.ssl.bundle.jks.web-bundle.keystore.location=store.p12\nspring.ssl.bundle.jks.web-bundle.keystore.password=changeit\n")
	write(t, root, "/srv/app/store.p12", string(testStore(t)))
	if got := describe(SpringBootPorts(root, "/srv/app/app.jar")); !reflect.DeepEqual(got, []string{"9443: shop.example.com blog.example.com"}) {
		t.Errorf("got %q", got)
	}
}

func TestSpringBootWithoutAUsablePassword(t *testing.T) {
	for name, password := range map[string]string{"environment": "${STORE_PASSWORD}", "wrong": "nope", "none": ""} {
		root := springJar(t, map[string][]byte{"keystore.p12": testStore(t),
			"application.properties": []byte("server.ssl.key-store=classpath:keystore.p12\nserver.ssl.key-store-password=" + password + "\n")})
		if got := describe(SpringBootPorts(root, "/srv/app/app.jar")); !reflect.DeepEqual(got, []string{"8080: "}) {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestSpringBootWithoutTLS(t *testing.T) {
	for name, text := range map[string]string{
		"no store": "server.port=8080\n",
		"disabled": "server.ssl.enabled=false\nserver.ssl.key-store=classpath:keystore.p12\n",
		"bad port": "server.port=${PORT}\nserver.ssl.key-store=classpath:keystore.p12\n",
	} {
		root := springJar(t, map[string][]byte{"application.properties": []byte(text)})
		if got := SpringBootPorts(root, "/srv/app/app.jar"); len(got) != 0 {
			t.Errorf("%s: got %v", name, got)
		}
	}
	if SpringBootPorts(t.TempDir(), "/nowhere/app.jar") != nil || SpringBootPorts("", "") != nil || SpringBootPorts(t.TempDir(), "app.jar") != nil {
		t.Error("a missing jar gave a port")
	}
}

func FuzzSpringSettings(f *testing.F) {
	f.Add("server:\n  ssl:\n    key-store: a\n", true)
	f.Add("server.ssl.key-store=a\n", false)
	f.Fuzz(func(t *testing.T, text string, yaml bool) {
		name := "application.properties"
		if yaml {
			name = "application.yml"
		}
		readSettings(map[string]string{}, name, text)
		settingValue(text, "x")
	})
}
