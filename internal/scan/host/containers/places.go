package containers

// Where the container engines keep their files. Each has a usual folder, and many servers
// use another: a bigger disk, named in the engine's settings file or by a link in the usual
// place. A folder that is a link is given by its real name, as the disk search finds the
// files there.
//
//	Docker               /etc/docker/daemon.json          "data-root" ("graph" until 2017)
//	Podman, CRI-O        /etc/containers/storage.conf     graphroot (and storage.conf.d)
//	CRI-O                /etc/crio/crio.conf              root (and crio.conf.d)
//	containerd           /etc/containerd/config.toml      root
//	k3s, RKE2            /etc/rancher/k3s/config.yaml     data-dir (and config.yaml.d)
//
// Without root, Docker and Podman keep them in the user's own folder, with settings files
// there. Not known: a folder that is only on a command line, such as dockerd's "--data-root".

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// dockerBases are the folders where Docker may keep its files.
func dockerBases(root string) []string {
	bases := []string{"/var/lib/docker", "/var/snap/docker/common/var-lib-docker"}
	bases = append(bases, dockerRoot(root, "/etc/docker/daemon.json")...)
	for _, home := range homes(root) {
		bases = append(bases, home+"/.local/share/docker")
		bases = append(bases, dockerRoot(root, home+"/.config/docker/daemon.json")...)
	}
	return realFolders(root, bases)
}

// dockerRoot gives the folder that a settings file of Docker's names, if it does.
func dockerRoot(root, file string) []string {
	var settings struct {
		DataRoot string `json:"data-root"`
		Graph    string `json:"graph"`
	}
	readJSON(filepath.Join(root, file), &settings)
	return []string{settings.DataRoot, settings.Graph}
}

// containerdBases are the folders where containerd may: its own, those that k3s and RKE2
// give it, and Docker's, for the one that Docker starts.
func containerdBases(root string) []string {
	bases := []string{"/var/lib/containerd", "/var/lib/rancher/k3s/agent/containerd", "/var/lib/rancher/rke2/agent/containerd",
		tomlValue(readText(filepath.Join(root, "/etc/containerd/config.toml")), "", "root")}
	for _, name := range []string{"k3s", "rke2"} {
		for _, text := range settingsAnd(root, "/etc/rancher/"+name+"/config.yaml", "*.yaml") {
			if folder := yamlValue(text, "data-dir"); folder != "" {
				bases = append(bases, folder+"/agent/containerd")
			}
		}
	}
	for _, docker := range dockerBases(root) {
		bases = append(bases, docker+"/containerd/daemon")
	}
	return realFolders(root, bases)
}

// storageBases are the folders where Podman and CRI-O may: the machine's own first, then
// each user's.
func storageBases(root string) []string {
	bases := []string{"/var/lib/containers/storage"}
	forUsers := []string{} // one for every user, with "$HOME" or "$USER" in it
	for _, text := range storageSettings(root, "/etc/containers", "/usr/share/containers") {
		bases = append(bases, tomlValue(text, "storage", "graphroot"))
		forUsers = append(forUsers, tomlValue(text, "storage", "rootless_storage_path"))
	}
	for _, text := range settingsAnd(root, "/etc/crio/crio.conf", "*") {
		bases = append(bases, tomlValue(text, "crio", "root"))
	}
	for _, home := range homes(root) {
		inHome := strings.NewReplacer("$HOME", home, "$USER", path.Base(home))
		bases = append(bases, home+"/.local/share/containers/storage")
		for _, text := range storageSettings(root, home+"/.config/containers") {
			bases = append(bases, inHome.Replace(tomlValue(text, "storage", "graphroot")))
		}
		for _, folder := range forUsers {
			bases = append(bases, inHome.Replace(folder))
		}
	}
	return realFolders(root, bases)
}

// storageSettings gives the text of the storage.conf in each folder, and of the files that
// Podman 6 adds to it (storage.conf.d).
func storageSettings(root string, folders ...string) []string {
	texts := []string{}
	for _, folder := range folders {
		texts = append(texts, settingsAnd(root, folder+"/storage.conf", "*.conf")...)
	}
	return texts
}

// settingsAnd gives the text of a settings file, and of those in the folder beside it that
// has its name and ".d".
func settingsAnd(root, file, added string) []string {
	files, _ := filepath.Glob(filepath.Join(root, file+".d", added))
	texts := []string{readText(filepath.Join(root, file))}
	for _, name := range files {
		texts = append(texts, readText(name))
	}
	return texts
}

// homes are the users' own folders.
func homes(root string) []string {
	found := []string{"/root"}
	entries, _ := os.ReadDir(filepath.Join(root, "home"))
	for _, entry := range entries {
		found = append(found, "/home/"+entry.Name())
	}
	return found
}

// realFolders gives the real names of those that are full names, once each. One that is not
// there stays as it is.
func realFolders(root string, folders []string) []string {
	top, err := filepath.EvalSymlinks(filepath.Join(root, "/"))
	if err != nil {
		top = root
	}
	found := []string{}
	for _, folder := range folders {
		// A "$" is a variable that is not known.
		if folder = path.Clean(folder); !path.IsAbs(folder) || folder == "/" || strings.Contains(folder, "$") {
			continue
		}
		if real, err := filepath.EvalSymlinks(filepath.Join(top, folder)); err == nil {
			if inside, err := filepath.Rel(top, real); err == nil && inside != "." && !strings.HasPrefix(inside, "..") {
				folder = "/" + filepath.ToSlash(inside)
			}
		}
		if !slices.Contains(found, folder) {
			found = append(found, folder)
		}
	}
	return found
}

// tomlValue gives a text setting from a section of a TOML file, "" for one before the first
// section. It reads only what these files need: a name, "=" and a quoted value on one line.
func tomlValue(text, section, name string) string {
	in := ""
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			in, _, _ = strings.Cut(line[1:], "]")
			in = strings.TrimSpace(in)
			continue
		}
		key, value, is := strings.Cut(line, "=")
		if value = strings.TrimSpace(value); !is || in != section || strings.TrimSpace(key) != name || value == "" {
			continue
		}
		if quote := value[:1]; quote == `"` || quote == "'" {
			value, _, _ = strings.Cut(value[1:], quote)
			return value
		}
	}
	return ""
}

// yamlValue gives a text setting at the top level of a YAML file, as k3s's settings are.
func yamlValue(text, name string) string {
	for line := range strings.Lines(text) {
		key, value, is := strings.Cut(line, ":")
		if !is || strings.Trim(key, `"'`) != name { // one that is indented is of something else
			continue
		}
		value = strings.TrimSpace(value)
		if value != "" && (value[0] == '"' || value[0] == '\'') {
			value, _, _ = strings.Cut(value[1:], value[:1])
			return value
		}
		value, _, _ = strings.Cut(value, " #")
		return strings.TrimSpace(value)
	}
	return ""
}
