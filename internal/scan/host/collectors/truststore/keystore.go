package truststore

// Java keystores: each Java installation's own list of trusted
// CAs, lib/security/cacerts. Java has used two formats for it:
//
//   - JKS, Java's own format, up to Java 17 (and in Red Hat's system copy,
//     /etc/pki/ca-trust/extracted/java/cacerts). Trusted certificates are
//     stored as plain DER; only a checksum at the end uses the password,
//     and it is not checked here.
//   - PKCS #12 without a password, from Java 18: the certificates are
//     stored unencrypted, so no password is needed.
//
// A PKCS #12 file whose certificates are encrypted (an older or hand-made
// keystore with a password) is not read: passwords are not guessed.
//
// The Go standard library reads neither format, and
// golang.org/x/crypto/pkcs12 reads only one key and certificate, so these
// are small readers of our own.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/certread"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// Kinds of Java store.
const (
	KindJavaCACerts     = "Java cacerts"
	KindJavaJSSECACerts = "Java jssecacerts"
)

// AddJavaStore reads a Java installation's trust store and adds it as a
// store used by that installation (home). Java uses
// lib/security/jssecacerts instead of cacerts when it exists (Java 8 JDKs
// keep both under jre/). Nothing is added if neither exists. locate is nil,
// except for a Java inside a container, where it says where to read a file
// as the container sees it (containers.View.Locate).
func (r *Result) AddJavaStore(root, home string, locate func(path string) string) {
	for _, folder := range []string{"lib/security", "jre/lib/security"} {
		for _, name := range []string{"jssecacerts", "cacerts"} {
			path := filepath.Join(home, folder, name)
			disk := filepath.Join(root, path)
			if locate != nil {
				disk = locate(path)
			}
			data, err := regularfile.Read(disk)
			if os.IsNotExist(err) {
				continue
			}
			kind := KindJavaCACerts
			if name == "jssecacerts" {
				kind = KindJavaJSSECACerts
			}
			if err != nil {
				r.Problems = append(r.Problems, "could not read the Java trust store "+path+": "+err.Error())
				return
			}
			certificates, format, err := certread.ParseKeystore(data)
			var partly *certread.PartError
			if errors.As(err, &partly) {
				r.Problems = append(r.Problems, "Java trust store "+path+": "+err.Error()) // the rest is used
			} else if err != nil {
				r.Problems = append(r.Problems, "could not read the Java trust store "+path+" ("+format+"): "+err.Error())
				return
			}
			// Linux distributions often link every Java's cacerts to one
			// shared file (Debian: /etc/ssl/certs/java/cacerts); the store
			// is named by that file, and the links are listed with it.
			store := Store{Kind: kind, Path: path, Note: "Java's own list of trusted CAs (" + format + ")",
				JavaHomes: []string{home}, Certificates: unique(certificates)}
			real := path
			if locate == nil {
				real = realPath(root, path)
			} else if relative, err := filepath.Rel(filepath.Join(root, "."), disk); err == nil {
				real = filepath.Join("/", relative)
			}
			if real != path {
				store.Path, store.AlsoAt = real, []string{path}
			}
			r.addStore(store)
			return // the first found is the one Java uses
		}
	}
}

// realPath follows symbolic links to the file's real name (without the
// root folder); the path itself if that cannot be done.
func realPath(root, path string) string {
	resolved, err := filepath.EvalSymlinks(filepath.Join(root, path))
	if err != nil {
		return path
	}
	relative, err := filepath.Rel(filepath.Join(root, "."), resolved)
	if err != nil || strings.HasPrefix(relative, "..") {
		return path
	}
	if root == "" { // Windows: the path keeps its drive
		return resolved
	}
	return string(filepath.Separator) + relative
}
