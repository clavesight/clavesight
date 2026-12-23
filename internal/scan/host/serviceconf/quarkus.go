package serviceconf

// A Quarkus program's TLS port and the names in its keystore, from its
// application.properties (or application.yml):
//
//	quarkus.http.ssl-port=8443
//	quarkus.http.ssl.certificate.key-store-file=/etc/app/keystore.p12
//	quarkus.http.ssl.certificate.key-store-password=secret
//
// or, with the TLS registry (Quarkus 3.13 and later), where the default
// configuration is "quarkus.tls.key-store.p12.path" and a named one
// "quarkus.tls.<name>.key-store.p12.path", chosen by
// quarkus.http.tls-configuration-name. Keycloak, which runs on Quarkus and so
// is recognised as Quarkus, keeps its settings in conf/keycloak.conf:
//
//	https-port=8443
//	https-key-store-file=/etc/keycloak/server.p12
//	https-key-store-password=secret
//
// A PEM certificate is named by quarkus.http.ssl.certificate.files, by
// quarkus.tls.key-store.pem.<name>.cert, or, for Keycloak, by
// https-certificate-file.
//
// The settings are looked for in the jar the program started from
// (quarkus-run.jar), in the jars of the application beside it (app/), and in
// the config folder next to it or the one above, and (for Keycloak) the conf
// folder above it; a later one wins. A setting of the "prod" profile replaces the
// plain one, and other profiles are not read. A relative keystore name is
// looked for under the jar's folder and the one above. A value taken from
// the environment or another property (${VAR}) is not known, apart from a
// default written in it, so a password given that way leaves the keystore
// closed. Keycloak's own default password is not tried.
//
// A password written in the settings opens the keystore it belongs to, as
// in jetty.go; it is not kept.

import (
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// QuarkusPorts reads the TLS port of the Quarkus program started from jar
// (a path inside root), with the names in its keystore. nil if its settings
// do not turn TLS on.
func QuarkusPorts(root, jar string) []WebPort {
	if jar == "" || !path.IsAbs(jar) {
		return nil
	}
	folder := path.Dir(jar)
	above := path.Dir(folder)

	// The settings, the least important first.
	raw := map[string]string{}
	var archives []string
	archives = append(archives, jar)
	archives = append(archives, rootfs.Glob(root, path.Join(folder, "app", "*.jar"))...)
	for _, archive := range archives {
		reader, err := regularfile.OpenZip(rootfs.Locate(root, archive))
		if err != nil {
			continue
		}
		for _, name := range []string{"application.properties", "application.yml", "application.yaml"} {
			if data := readZipFile(reader.Reader, name); data != nil {
				readSettings(raw, name, string(data))
			}
		}
		reader.Close()
	}
	for _, where := range []string{path.Join(above, "config"), path.Join(folder, "config")} {
		for _, name := range []string{"application.properties", "application.yml", "application.yaml"} {
			if data := readSetting(root, path.Join(where, name)); data != nil {
				readSettings(raw, name, string(data))
			}
		}
	}
	settings := profileSettings(raw)
	// Keycloak's file has its own names for the same things.
	if data := readSetting(root, path.Join(above, "conf", "keycloak.conf")); data != nil {
		keycloak := map[string]string{}
		readSettings(keycloak, "keycloak.properties", string(data))
		for key, to := range map[string]string{
			"httpsport":             "quarkus.http.sslport",
			"httpscertificatefile":  "quarkus.http.ssl.certificate.files",
			"httpskeystorefile":     "quarkus.http.ssl.certificate.keystorefile",
			"httpskeystorepassword": "quarkus.http.ssl.certificate.keystorepassword",
		} {
			if value, set := keycloak[key]; set {
				settings[to] = value
			}
		}
	}

	// The keystore the settings name, and the passwords written for it.
	file := settings["quarkus.http.ssl.certificate.keystorefile"]
	passwords := []string{settings["quarkus.http.ssl.certificate.keystorepassword"], settings["quarkus.http.ssl.certificate.keystorekeypassword"]}
	pems := strings.Split(settings["quarkus.http.ssl.certificate.files"]+","+settings["quarkus.http.ssl.certificate.file"], ",")
	pems = slices.DeleteFunc(pems, func(name string) bool { return strings.TrimSpace(name) == "" })
	if file == "" && len(pems) == 0 {
		prefix := "quarkus.tls."
		if name := normalKey(settings["quarkus.http.tlsconfigurationname"]); name != "" {
			prefix += name + "."
		}
		for _, kind := range []string{"p12", "jks"} {
			if f := settings[prefix+"keystore."+kind+".path"]; f != "" {
				file = f
				passwords = []string{settings[prefix+"keystore."+kind+".password"], settings[prefix+"keystore."+kind+".keypassword"]}
			}
		}
		for _, key := range slices.Sorted(maps.Keys(settings)) {
			if name, found := strings.CutPrefix(key, prefix+"keystore.pem."); found && strings.HasSuffix(name, ".cert") {
				pems = append(pems, settings[key])
			}
		}
	}
	if file == "" && len(pems) == 0 {
		return nil
	}
	portText := "8443" // Quarkus's own default
	if raw, set := settings["quarkus.http.sslport"]; set {
		portText = settingValue(raw, "")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil
	}
	result := WebPort{Port: port, Names: []string{}, Skipped: []string{}}

	var known []string
	for _, password := range passwords {
		if password = settingValue(password, ""); password != "" && !contains(known, password) {
			known = append(known, password)
		}
	}
	// add takes the names of the first file of that name that can be read.
	add := func(file string, read func(file string) []string) {
		file = strings.TrimPrefix(settingValue(file, ""), "file:")
		if strings.HasPrefix(file, "classpath:") || file == "" {
			return // inside the application, not read
		}
		candidates := []string{file}
		if !path.IsAbs(file) {
			candidates = []string{path.Join(folder, file), path.Join(above, file)}
		}
		for _, candidate := range candidates {
			if names := read(candidate); names != nil {
				result.Add(names)
				return
			}
		}
	}
	add(file, func(file string) []string { return keystoreNames(root, file, known) })
	for _, pem := range pems {
		add(pem, func(file string) []string { return pemFileNames(root, file) })
	}
	return []WebPort{result}
}

// profileSettings gives the settings of the "prod" profile: those with no
// profile, replaced by the same ones written as "%prod.name". The settings
// of other profiles (dev, test) are left out.
func profileSettings(raw map[string]string) map[string]string {
	settings := map[string]string{}
	for key, value := range raw {
		if !strings.HasPrefix(key, "%") {
			settings[key] = value
		}
	}
	for key, value := range raw {
		if name, found := strings.CutPrefix(key, "%prod."); found {
			settings[name] = value
		}
	}
	return settings
}
