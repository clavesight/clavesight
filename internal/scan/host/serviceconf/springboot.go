package serviceconf

// A Spring Boot program's TLS port and the names in its keystore, from its
// application.properties or application.yml:
//
//	server.port=8443
//	server.ssl.key-store=classpath:keystore.p12      (or file:/etc/app/keystore.p12)
//	server.ssl.key-store-password=secret
//
// or, with an SSL bundle (Spring Boot 3.1 and later):
//
//	server.ssl.bundle=web
//	spring.ssl.bundle.jks.web.keystore.location=file:/etc/app/web.p12
//	spring.ssl.bundle.jks.web.keystore.password=secret
//
// A PEM certificate is named by server.ssl.certificate, or by
// spring.ssl.bundle.pem.web.keystore.certificate, which may also hold the
// certificate itself. A bundle is used in place of the settings under server.ssl.
//
// The settings are looked for in the jar (BOOT-INF/classes) and next to it
// (the folder holding the jar, and its config folder); a later one wins, as
// Spring Boot's own order has it. The folder a program was started in is not
// known to the reader, so settings kept only there are not seen. Keys are
// matched as Spring Boot's relaxed binding does (key-store, keyStore and
// KEY_STORE are the same). A value taken from the environment or another
// property (${VAR}) is not known, apart from a default written in it
// (${PORT:8443}), so a password given that way leaves the keystore closed.
// The YAML reader understands nested keys and plain values only. Only the
// first document of a file is read.
//
// A password written in the settings opens the keystore it belongs to, as
// in jetty.go; it is not kept.

import (
	"archive/zip"
	"io"
	"path"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// maxSpringSetting is the most of one settings file that is read.
const maxSpringSetting = 1 << 20

// SpringBootPorts reads the TLS port of the Spring Boot program started
// from jar (a path inside root), with the names in its keystore. nil if
// its settings do not turn TLS on.
func SpringBootPorts(root, jar string) []WebPort {
	if jar == "" || !path.IsAbs(jar) {
		return nil
	}
	folder := path.Dir(jar)
	archive, err := regularfile.OpenZip(rootfs.Locate(root, jar))
	if err == nil {
		defer archive.Close()
	}
	inJar := func(name string) []byte {
		if archive == nil {
			return nil
		}
		return readZipFile(archive.Reader, "BOOT-INF/classes/"+name)
	}

	// The settings, the least important first: the jar's, then those next to
	// it. In one place, a properties file wins over YAML.
	settings := map[string]string{}
	for _, where := range []func(string) []byte{
		inJar,
		func(n string) []byte { return readSetting(root, path.Join(folder, n)) },
		func(n string) []byte { return readSetting(root, path.Join(folder, "config", n)) },
	} {
		for _, name := range []string{"application.yaml", "application.yml", "application.properties"} {
			if data := where(name); data != nil {
				readSettings(settings, name, firstDocument(string(data)))
			}
		}
	}

	// A keystore or a PEM certificate, given directly or by an SSL bundle.
	location, certificate := settings["server.ssl.keystore"], settings["server.ssl.certificate"]
	passwords := []string{settings["server.ssl.keystorepassword"], settings["server.ssl.keypassword"]}
	bundle := settings["server.ssl.bundle"]
	if bundle != "" {
		name := normalKey(settingValue(bundle, ""))
		jks := "spring.ssl.bundle.jks." + name + "."
		location, certificate = settings[jks+"keystore.location"], settings["spring.ssl.bundle.pem."+name+".keystore.certificate"]
		passwords = []string{settings[jks+"keystore.password"], settings[jks+"key.password"]}
	}
	if location == "" && certificate == "" && bundle == "" || strings.EqualFold(settings["server.ssl.enabled"], "false") {
		return nil
	}
	portText := "8080" // Spring Boot's own default
	if raw, set := settings["server.port"]; set {
		portText = settingValue(raw, "") // "" if it comes from somewhere unknown
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil
	}
	result := WebPort{Port: port, Names: []string{}, Skipped: []string{}}
	// read gives what a location names: a file in the jar, or on the disk.
	read := func(location string) []byte {
		location = settingValue(location, "")
		if location == "" {
			return nil // named by something that is not known
		}
		if name, found := strings.CutPrefix(location, "classpath:"); found {
			return inJar(strings.TrimPrefix(name, "/"))
		}
		file := strings.TrimPrefix(location, "file:")
		if !path.IsAbs(file) {
			file = path.Join(folder, file)
		}
		data, err := rootfs.ReadFile(root, file, maxKeystore)
		if err != nil {
			return nil
		}
		return data
	}
	if strings.Contains(certificate, "-----BEGIN") {
		result.Add(pemNames([]byte(certificate)))
	} else if certificate != "" {
		result.Add(pemNames(read(certificate)))
	}

	var known []string
	for _, password := range passwords {
		if password = settingValue(password, ""); password != "" && !contains(known, password) {
			known = append(known, password)
		}
	}
	if data := read(location); data != nil {
		result.Add(namesIn(data, known))
	}
	return []WebPort{result}
}

// readSetting reads one settings file next to the jar.
func readSetting(root, name string) []byte {
	data, err := rootfs.ReadFile(root, name, maxSpringSetting)
	if err != nil {
		return nil
	}
	return data
}

// firstDocument is what a properties file holds before a line "#---" or
// "!---". What follows is another document, often for one profile only.
// (readSettings does the same for YAML's "---".)
func firstDocument(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if line = strings.TrimRight(line, " \t\r"); line == "#---" || line == "!---" {
			return strings.Join(lines[:i], "\n")
		}
	}
	return text
}

// readZipFile reads one file of an archive, nil if it is not there or is
// larger than a keystore may be.
func readZipFile(archive *zip.Reader, name string) []byte {
	for _, file := range archive.File {
		if file.Name != name || file.UncompressedSize64 > maxKeystore {
			continue
		}
		handle, err := file.Open()
		if err != nil {
			return nil
		}
		defer handle.Close()
		data, err := io.ReadAll(io.LimitReader(handle, maxKeystore))
		if err != nil {
			return nil
		}
		return data
	}
	return nil
}

// normalKey makes a settings key comparable: lower case, with "-" and "_"
// removed, as Spring Boot's relaxed binding treats them. Dots stay, and so
// do the parts of a bundle name.
func normalKey(key string) string {
	return strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(key))
}

// settingValue gives a settings value with "${name:default}" replaced by its
// default, and the fallback for a value that cannot be told (${name}).
func settingValue(value, fallback string) string {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "${") {
		text := propertyDefault(value)
		if text == value || strings.Contains(text, "${") || text == "" {
			return fallback
		}
		return text
	}
	if value == "" {
		return fallback
	}
	return value
}

// readSettings adds the settings of a properties or YAML file to the map,
// keys normalised, later values replacing earlier ones.
func readSettings(into map[string]string, name, text string) {
	if strings.HasSuffix(name, ".properties") {
		for _, line := range propertyLines(text) {
			if key, value := splitProperty(line); key != "" {
				into[normalKey(key)] = value
			}
		}
		return
	}
	// YAML: nested keys by indentation, "key: value" lines.
	type level struct {
		indent int
		key    string
	}
	var stack []level
	started := false // some setting has been read in the first document
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, " \t\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "---" {
			if started {
				return // the first document only
			}
			continue
		}
		if trimmed == "" || trimmed[0] == '#' || trimmed[0] == '-' {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		key, value, found := strings.Cut(trimmed, ":")
		if !found {
			continue
		}
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		parts := []string{}
		for _, l := range stack {
			parts = append(parts, l.key)
		}
		key = strings.Trim(strings.TrimSpace(key), `"'`)
		value = strings.TrimSpace(value)
		if quote := strings.IndexAny(value, `"'`); quote == 0 { // may hold " #"
			value = value[:1+lengthTo(value[1:], value[0])]
		} else {
			value = strings.TrimSpace(withoutComment(value))
		}
		if value == "" {
			stack = append(stack, level{indent, key})
			continue
		}
		started = true
		if value[0] == '"' || value[0] == '\'' { // its own quotes only: the value may hold the other kind
			value = value[1:]
		}
		into[normalKey(strings.Join(append(parts, key), "."))] = value
	}
}
