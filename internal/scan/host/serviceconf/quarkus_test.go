package serviceconf

import (
	"archive/zip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// zipAt makes a jar with the files given (names at its root) inside root.
func zipAt(t *testing.T, root, name string, files map[string]string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	archive := zip.NewWriter(file)
	for entry, text := range files {
		w, _ := archive.Create(entry)
		w.Write([]byte(text))
	}
	archive.Close()
	file.Close()
}

func TestQuarkusProperties(t *testing.T) {
	for name, settings := range map[string]string{
		"direct": "quarkus.http.ssl-port=7443\nquarkus.http.ssl.certificate.key-store-file=/srv/q/store.p12\nquarkus.http.ssl.certificate.key-store-password=changeit\n",
		// A relative name, the default port, and the prod profile's password.
		"profile":          "quarkus.http.ssl.certificate.key-store-file=store.p12\nquarkus.http.ssl.certificate.key-store-password=wrong\n%prod.quarkus.http.ssl.certificate.key-store-password=changeit\n%dev.quarkus.http.ssl-port=1234\n",
		"registry":         "quarkus.http.ssl-port=7443\nquarkus.http.tls-configuration-name=web\nquarkus.tls.web.key-store.p12.path=/srv/q/store.p12\nquarkus.tls.web.key-store.p12.password=changeit\n",
		"default registry": "quarkus.http.ssl-port=7443\nquarkus.tls.key-store.p12.path=/srv/q/store.p12\nquarkus.tls.key-store.p12.password=${STORE_PASS:changeit}\n",
	} {
		root := t.TempDir()
		write(t, root, "/srv/q/store.p12", string(testStore(t)))
		zipAt(t, root, "/srv/q/quarkus-app/quarkus-run.jar", nil)
		zipAt(t, root, "/srv/q/quarkus-app/app/app.jar", map[string]string{"application.properties": settings})
		want := "7443: shop.example.com blog.example.com"
		if name == "profile" {
			want = "8443: shop.example.com blog.example.com"
		}
		if got := describe(QuarkusPorts(root, "/srv/q/quarkus-app/quarkus-run.jar")); !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestQuarkusConfigFolderWins(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/srv/q/store.p12", string(testStore(t)))
	zipAt(t, root, "/srv/q/quarkus-app/quarkus-run.jar", nil)
	zipAt(t, root, "/srv/q/quarkus-app/app/app.jar", map[string]string{"application.properties": "quarkus.http.ssl-port=1111\nquarkus.http.ssl.certificate.key-store-file=/srv/q/store.p12\n"})
	write(t, root, "/srv/q/config/application.properties", "quarkus.http.ssl-port=7443\nquarkus.http.ssl.certificate.key-store-password=changeit\n")
	if got := describe(QuarkusPorts(root, "/srv/q/quarkus-app/quarkus-run.jar")); !reflect.DeepEqual(got, []string{"7443: shop.example.com blog.example.com"}) {
		t.Errorf("got %q", got)
	}
}

func TestQuarkusKeycloak(t *testing.T) {
	root := t.TempDir()
	zipAt(t, root, "/opt/keycloak/lib/quarkus-run.jar", nil)
	write(t, root, "/opt/keycloak/conf/server.p12", string(testStore(t)))
	write(t, root, "/opt/keycloak/conf/keycloak.conf", "# Keycloak\nhttps-port=7443\nhttps-key-store-file=/opt/keycloak/conf/server.p12\nhttps-key-store-password=changeit\n")
	if got := describe(QuarkusPorts(root, "/opt/keycloak/lib/quarkus-run.jar")); !reflect.DeepEqual(got, []string{"7443: shop.example.com blog.example.com"}) {
		t.Errorf("got %q", got)
	}
}

func TestQuarkusWithoutAUsablePassword(t *testing.T) {
	// The port is known, the names are not; or there is no port to know.
	for name, settings := range map[string]string{
		"wrong":       "quarkus.http.ssl.certificate.key-store-file=/srv/q/store.p12\nquarkus.http.ssl.certificate.key-store-password=nope\n",
		"property":    "quarkus.http.ssl.certificate.key-store-file=/srv/q/store.p12\nquarkus.http.ssl.certificate.key-store-password=${STORE_PASS}\n",
		"in the jar":  "quarkus.http.ssl.certificate.key-store-file=classpath:store.p12\nquarkus.http.ssl.certificate.key-store-password=changeit\n",
		"no keystore": "quarkus.http.port=8080\n",
		"odd port":    "quarkus.http.ssl-port=${PORT}\nquarkus.http.ssl.certificate.key-store-file=/srv/q/store.p12\n",
	} {
		root := t.TempDir()
		write(t, root, "/srv/q/store.p12", string(testStore(t)))
		zipAt(t, root, "/srv/q/quarkus-app/quarkus-run.jar", map[string]string{"application.properties": settings})
		got := describe(QuarkusPorts(root, "/srv/q/quarkus-app/quarkus-run.jar"))
		switch name {
		case "no keystore", "odd port":
			if len(got) != 0 {
				t.Errorf("%s: got %q", name, got)
			}
		default:
			if !reflect.DeepEqual(got, []string{"8443: "}) {
				t.Errorf("%s: got %q", name, got)
			}
		}
	}
	if QuarkusPorts(t.TempDir(), "/nowhere.jar") != nil || QuarkusPorts("", "") != nil {
		t.Error("a missing jar gave a port")
	}
}

func FuzzQuarkusSettings(f *testing.F) {
	f.Add("quarkus.http.ssl-port=8443\nquarkus.tls.key-store.p12.path=/a\n%prod.quarkus.http.ssl-port=1\n")
	f.Add("quarkus:\n  http:\n    ssl-port: 9\n")
	f.Fuzz(func(t *testing.T, text string) {
		root := t.TempDir()
		zipAt(t, root, "/q/quarkus-run.jar", map[string]string{"application.properties": text, "application.yml": text})
		for _, port := range QuarkusPorts(root, "/q/quarkus-run.jar") {
			if port.Port < 1 || port.Port > 65535 || len(port.Names) > maxWebNames {
				t.Fatalf("bad result %+v", port)
			}
		}
	})
}
