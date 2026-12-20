package java

// This file reads a Java installation's version and vendor without
// running it:
//
//   - Java 9 and later, and most Java 8 builds, have a "release" file in
//     the installation folder: plain KEY="value" lines, for example
//     JAVA_VERSION="21.0.13.1" and IMPLEMENTOR="Red Hat, Inc.".
//   - Red Hat's Java 8 has no release file. Its lib/rt.jar (a zip file)
//     holds a manifest with "Implementation-Version: 1.8.0_514" and
//     "Implementation-Vendor: Red Hat, Inc.".

import (
	"archive/zip"
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// identity is what the release file or rt.jar says.
type identity struct {
	version   string // as written, for example "21.0.13.1" or "1.8.0_514"
	vendor    string // for example "Eclipse Adoptium"
	imageType string // "JDK" or "JRE", if known
	from      string // the file it was read from (a system path)
}

// readIdentity reads the version of the Java installed at home (a system
// path; locate says where to read it).
func readIdentity(locate locator, home string) (identity, bool) {
	release := filepath.Join(home, "release")
	if data, err := regularfile.Read(locate(release)); err == nil {
		values := releaseValues(string(data))
		if values["JAVA_VERSION"] != "" {
			return identity{
				version:   values["JAVA_VERSION"],
				vendor:    values["IMPLEMENTOR"],
				imageType: values["IMAGE_TYPE"],
				from:      release,
			}, true
		}
	}
	for _, jar := range []string{"lib/rt.jar", "jre/lib/rt.jar"} {
		path := filepath.Join(home, filepath.FromSlash(jar))
		if manifest, ok := readManifest(locate(path)); ok && manifest["Implementation-Version"] != "" {
			return identity{
				version: manifest["Implementation-Version"],
				vendor:  manifest["Implementation-Vendor"],
				from:    path,
			}, true
		}
	}
	return identity{}, false
}

// releaseValues reads a release file's KEY="value" lines.
func releaseValues(text string) map[string]string {
	values := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		values[strings.TrimSpace(key)] = strings.Trim(strings.TrimSpace(value), `"`)
	}
	return values
}

// readManifest reads the main section of a jar's META-INF/MANIFEST.MF:
// "Name: value" lines up to the first blank line. Only the zip's index and
// that one entry are read, not the whole (large) file.
func readManifest(path string) (map[string]string, bool) {
	archive, file, err := openZip(path)
	if err != nil {
		return nil, false
	}
	defer file.Close()
	for _, file := range archive.File {
		if file.Name != "META-INF/MANIFEST.MF" {
			continue
		}
		reader, err := file.Open()
		if err != nil {
			return nil, false
		}
		defer reader.Close()
		values := map[string]string{}
		lines := bufio.NewScanner(io.LimitReader(reader, 64*1024))
		for lines.Scan() {
			line := strings.TrimSpace(lines.Text())
			if line == "" {
				break // the end of the main section
			}
			if key, value, found := strings.Cut(line, ":"); found {
				values[strings.TrimSpace(key)] = strings.TrimSpace(value)
			}
		}
		return values, true
	}
	return nil, false
}

// openZip opens a jar as a zip archive, if it is an ordinary file. Close the
// file when done with the archive.
func openZip(path string) (*zip.Reader, *os.File, error) {
	file, err := regularfile.Open(path)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err == nil {
		var archive *zip.Reader
		if archive, err = zip.NewReader(file, info.Size()); err == nil {
			return archive, file, nil
		}
	}
	file.Close()
	return nil, nil, err
}
