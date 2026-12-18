package truststore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/scan/host/certread"
)

// The keystores in testdata were made with keytool from Java 21
// (eclipse-temurin:21-jre), from testdata/corp.crt and pending.crt:
//
//   - keytool-jks: JKS, both as trusted certificates, plus a private key
//     entry (whose certificate must not be taken as trusted);
//   - keytool-pkcs12-no-password: PKCS #12 with
//     keystore.pkcs12.certProtectionAlgorithm=NONE and macAlgorithm=NONE,
//     as Java 18 and later ship cacerts;
//   - keytool-pkcs12-password: PKCS #12 with keytool's defaults, whose
//     certificates are encrypted with the password.
func readTestdata(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func names(t *testing.T, name string) (string, string, error) {
	certificates, format, err := certread.ParseKeystore(readTestdata(t, name))
	list := []string{}
	for _, certificate := range certificates {
		list = append(list, certificate.Subject.CommonName)
	}
	return strings.Join(list, ","), format, err
}

func TestParseKeystores(t *testing.T) {
	for _, test := range []struct{ file, want, format string }{
		{"keytool-jks", "Test Corporate P-256 Root,Test Pending Root", "JKS"},
		{"keytool-pkcs12-no-password", "Test Corporate P-256 Root,Test Pending Root", "PKCS #12"},
	} {
		got, format, err := names(t, test.file)
		// keytool may write entries in any order.
		sorted := strings.Split(got, ",")
		if len(sorted) == 2 && sorted[0] > sorted[1] {
			got = sorted[1] + "," + sorted[0]
		}
		if err != nil || got != test.want || format != test.format {
			t.Errorf("%s: got %q (%s), %v", test.file, got, format, err)
		}
	}
	if _, _, err := names(t, "keytool-pkcs12-password"); err != certread.ErrEncrypted {
		t.Errorf("password-protected PKCS #12: %v", err)
	}
	if _, _, err := certread.ParseKeystore([]byte("-----BEGIN CERTIFICATE-----")); err == nil {
		t.Error("PEM text read as a keystore")
	}
	// A cut-off file is an error, not a crash.
	jks := readTestdata(t, "keytool-jks")
	if _, _, err := certread.ParseKeystore(jks[:len(jks)/2]); err == nil {
		t.Error("cut-off JKS read without an error")
	}
}

func TestAddJavaStore(t *testing.T) {
	root := t.TempDir()
	corp, pending := readTestdata(t, "corp.crt"), readTestdata(t, "pending.crt")
	put(t, root, "etc/ssl/certs/ca-certificates.crt", string(corp)+string(pending))

	// Every keystore holds the same two roots as the system store, so
	// they are all one list, used by each Java. Java 17 has a jssecacerts,
	// which Java uses instead of cacerts (its cacerts, which could not be
	// read, must not be). A Java 8 JDK keeps them under jre/. A Java with
	// only a password-protected keystore is a problem, not a store.
	put(t, root, "opt/java21/lib/security/cacerts", string(readTestdata(t, "keytool-pkcs12-no-password")))
	put(t, root, "opt/java17/lib/security/cacerts", string(readTestdata(t, "keytool-pkcs12-password")))
	put(t, root, "opt/java17/lib/security/jssecacerts", string(readTestdata(t, "keytool-jks")))
	put(t, root, "opt/java8/jre/lib/security/cacerts", string(readTestdata(t, "keytool-jks")))
	put(t, root, "opt/locked/lib/security/cacerts", string(readTestdata(t, "keytool-pkcs12-password")))

	result := Read(root, nil)
	for _, home := range []string{"/opt/java21", "/opt/java17", "/opt/java8", "/opt/locked", "/opt/none"} {
		result.AddJavaStore(root, home, nil)
	}
	got := []string{}
	for _, store := range result.Stores {
		// Windows gives paths back with "\\"; compare them with "/".
		got = append(got, filepath.ToSlash(store.Kind+" "+store.Path+" also "+strings.Join(store.AlsoAt, ",")+" java "+strings.Join(store.JavaHomes, ",")))
	}
	want := "system /etc/ssl/certs/ca-certificates.crt also /opt/java21/lib/security/cacerts,/opt/java17/lib/security/jssecacerts," +
		"/opt/java8/jre/lib/security/cacerts java /opt/java21,/opt/java17,/opt/java8"
	if strings.Join(got, "|") != want {
		t.Errorf("stores:\n got %s\nwant %s", strings.Join(got, "|"), want)
	}
	if len(result.Problems) != 1 || !strings.Contains(filepath.ToSlash(result.Problems[0]), "/opt/locked/lib/security/cacerts (PKCS #12): its certificates are encrypted") {
		t.Errorf("problems: %v", result.Problems)
	}
}

// TestJavaStoreLinks: Debian links every Java's cacerts to one shared
// file, which names the store; the links are listed with it.
func TestJavaStoreLinks(t *testing.T) {
	root := longTempDir(t)
	put(t, root, "etc/ssl/certs/java/cacerts", string(readTestdata(t, "keytool-jks")))
	for _, home := range []string{"usr/lib/jvm/java-17", "usr/lib/jvm/java-21"} {
		os.MkdirAll(filepath.Join(root, home, "lib/security"), 0o755)
		// Relative, so it stays inside the test folder.
		if err := os.Symlink("../../../../../../etc/ssl/certs/java/cacerts", filepath.Join(root, home, "lib/security/cacerts")); err != nil {
			t.Skip("symbolic links not available:", err)
		}
	}
	result := &Result{AddedLocally: map[string]string{}}
	result.AddJavaStore(root, "/usr/lib/jvm/java-17", nil)
	result.AddJavaStore(root, "/usr/lib/jvm/java-21", nil)
	if len(result.Stores) != 1 || len(result.Problems) != 0 {
		t.Fatalf("stores %+v, problems %v", result.Stores, result.Problems)
	}
	store := result.Stores[0]
	if filepath.ToSlash(store.Path) != "/etc/ssl/certs/java/cacerts" ||
		filepath.ToSlash(strings.Join(store.AlsoAt, ",")) != "/usr/lib/jvm/java-17/lib/security/cacerts,/usr/lib/jvm/java-21/lib/security/cacerts" ||
		strings.Join(store.JavaHomes, ",") != "/usr/lib/jvm/java-17,/usr/lib/jvm/java-21" {
		t.Errorf("store: %s also %v java %v", store.Path, store.AlsoAt, store.JavaHomes)
	}
}

func TestReadKeystoreWithKeys(t *testing.T) {
	// Made with "openssl pkcs12 -export -certpbe NONE" (the certificate in
	// clear, the key encrypted) and "keytool -genkeypair -storetype JKS".
	for name, subject := range map[string]string{
		"openssl-pkcs12-with-key": "CN=keystore-test", "keytool-jks-with-key": "CN=jks-key-test"} {
		store, err := certread.ReadKeystore(readTestdata(t, name))
		if err != nil || store.PrivateKeys != 1 || len(store.Certificates) != 1 ||
			store.Certificates[0].Subject.String() != subject {
			t.Errorf("%s: %+v, %v", name, store, err)
		}
	}
	// The usual "openssl pkcs12 -export": the certificates are encrypted.
	if _, err := certread.ReadKeystore(readTestdata(t, "openssl-pkcs12-encrypted")); err != certread.ErrEncrypted {
		t.Errorf("encrypted: %v", err)
	}
	// The trusted-certificates reader still leaves a key's chain out.
	if certificates, _, err := certread.ParseKeystore(readTestdata(t, "keytool-jks-with-key")); err != nil || len(certificates) != 0 {
		t.Errorf("parseKeystore: %d, %v", len(certificates), err)
	}
}

// longTempDir is t.TempDir() with its full name. On Windows the temporary
// folder may be given in the short form (RUNNER~1, on GitHub's machines),
// while the paths read back from it have the long one.
func longTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}
