package java

// This file looks inside a Java's own files for the post-quantum hybrid
// TLS group X25519MLKEM768, rather than going by the version alone.
//
// Java 27 added the group to TLS 1.3 (JEP 527), on by default. Vendors
// are bringing it back to older versions: Oracle's release note lists
// 17.0.22, 21.0.14 and 25.0.5, and other builds may follow. A version
// rule would call those "no", so the group's name is looked for in the
// files where Java keeps its TLS code:
//
//   - Java 9 and later: lib/modules, one large file holding every class;
//   - Java 8: the JSSE classes in jre/lib/jsse.jar (or lib/jsse.jar in a
//     JRE), a zip file whose entries are compressed, so each class file
//     under sun/security/ssl/ is read out of it.
//
// The classic group's name "x25519", which every Java with TLS 1.3 has in
// the same code, is the control: when it is found but the hybrid group is
// not, the Java really lacks it. When neither is found (the file was
// compressed by jlink, or could not be read) nothing is known, and the
// version decides as before. Whether a Java that has the group also offers it
// without being asked is read from its default list (defaultgroups.go). Checked against Oracle JDK 27.0.1.0.3 (the
// name is in lib/modules, and Java lists it first among its enabled
// groups), Debian's Java 11, 17 and 21 and the Java 16 inside SoapUI (no
// hybrid group), December 2026.

import (
	"bytes"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

var (
	hybridGroupName  = []byte(catalogue.HybridGroup)
	classicGroupName = []byte("x25519")
)

// hybridGroupIn searches one Java installation's files for the hybrid group.
// inFiles is Unknown if neither name was found, so that the files tell nothing;
// byDefault if the default list could not be read.
func hybridGroupIn(locate locator, home string) (inFiles, byDefault scalar.Tri) {
	// Java 9 and later.
	if file, err := regularfile.Open(locate(filepath.Join(home, "lib", "modules"))); err == nil {
		defer file.Close()
		for _, name := range groupListClasses {
			if class := classFromModules(file, tlsPackage, name); class != nil {
				byDefault = hybridByDefault(class)
				break
			}
		}
		if byDefault.IsYes() {
			return scalar.Yes, scalar.Yes // no need to read 140 MB as well
		}
		hybrid, classic := searchReader(file)
		return groupFrom(hybrid, classic), byDefault
	}
	// Java 8.
	for _, jar := range []string{filepath.Join(home, "jre", "lib", "jsse.jar"), filepath.Join(home, "lib", "jsse.jar"),
		filepath.Join(home, "jre", "lib", "rt.jar"), filepath.Join(home, "lib", "rt.jar")} {
		if inFiles, byDefault, read := searchJar(locate(jar)); read {
			return inFiles, byDefault
		}
	}
	return scalar.Unknown, scalar.Unknown
}

// groupFrom turns what was found into an answer.
func groupFrom(hybrid, classic bool) scalar.Tri {
	switch {
	case hybrid:
		return scalar.Yes
	case classic:
		return scalar.No
	}
	return scalar.Unknown
}

// searchJar searches the TLS classes inside a Java 8 jar file; read is
// false when the file is not there or not a jar, or holds no TLS classes,
// so another file can be tried.
func searchJar(path string) (inFiles, byDefault scalar.Tri, read bool) {
	archive, file, err := openZip(path)
	if err != nil {
		return scalar.Unknown, scalar.Unknown, false
	}
	defer file.Close()
	hybrid, classic, seen := false, false, false
	for _, entry := range archive.File {
		name, inPackage := strings.CutPrefix(entry.Name, tlsPackage+"/")
		name, isClass := strings.CutSuffix(name, ".class")
		if !inPackage || !isClass {
			continue
		}
		seen = true
		content, err := entry.Open()
		if err != nil {
			continue
		}
		if slices.Contains(groupListClasses, name) {
			if class, err := io.ReadAll(io.LimitReader(content, classLimit)); err == nil {
				byDefault = hybridByDefault(class)
			}
		} else if !hybrid { // else there is nothing more to learn
			h, c := searchReader(content)
			hybrid, classic = h, classic || c
		}
		content.Close()
	}
	if !seen {
		return scalar.Unknown, scalar.Unknown, false
	}
	return groupFrom(hybrid || byDefault.IsYes(), classic), byDefault, true
}

// searchReader reads a file through once, in blocks, looking for both
// names. Each block starts with the end of the one before, so a name lying
// across the join is still seen.
func searchReader(r io.Reader) (hybrid, classic bool) {
	const blockSize = 1 << 20
	overlap := len(hybridGroupName) - 1
	buffer := make([]byte, overlap+blockSize)
	kept := 0
	for {
		n, err := io.ReadFull(r, buffer[kept:])
		total := kept + n
		block := buffer[:total]
		hybrid = hybrid || bytes.Contains(block, hybridGroupName)
		classic = classic || bytes.Contains(block, classicGroupName)
		if hybrid || err != nil { // err is io.EOF or io.ErrUnexpectedEOF at the end
			return hybrid, classic
		}
		if total > overlap {
			kept = copy(buffer, buffer[total-overlap:total])
		} else {
			kept = total
		}
	}
}
