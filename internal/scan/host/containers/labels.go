package containers

// The labels of Docker's running containers. Some programs take their settings from them:
// Traefik learns from a container's labels which sites it serves.
//
// Docker keeps them in the file it starts the container from, which also has the variables
// the container starts with, and those can be passwords. A label can hold one too (Traefik's
// "basicauth.users"). The caller says which labels it wants, and nothing else is kept.

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// dockerBase is where Docker keeps its files, unless it is told of another place.
const dockerBase = "/var/lib/docker"

// RunningLabels gives, for each of Docker's running containers that has any, the labels
// whose names are wanted. root is "/" except in tests. Reading them needs root.
//
// Not found: the labels of Podman's containers, and of a Docker Swarm's services, which
// are in the swarm's own store.
func RunningLabels(root string, wanted func(name string) bool) []map[string]string {
	found := []map[string]string{}
	folder := filepath.Join(root, dockerBase, "containers")
	entries, _ := os.ReadDir(folder) // no Docker, or not ours to read: no labels
	for _, entry := range entries {
		labels := labelsWanted{wanted: wanted, kept: map[string]string{}}
		config := struct {
			State  struct{ Running bool }
			Config struct{ Labels *labelsWanted }
		}{}
		config.Config.Labels = &labels
		if readJSON(filepath.Join(folder, entry.Name(), "config.v2.json"), &config) && config.State.Running && len(labels.kept) > 0 {
			found = append(found, labels.kept)
		}
	}
	return found
}

// labelsWanted drops the other labels as the file is read.
type labelsWanted struct {
	wanted func(name string) bool
	kept   map[string]string
}

// UnmarshalJSON picks the labels out.
func (l *labelsWanted) UnmarshalJSON(data []byte) error {
	var all map[string]string
	if json.Unmarshal(data, &all) != nil {
		return nil // not labels: there are none
	}
	for name, value := range all {
		if l.wanted(name) {
			l.kept[name] = value
		}
	}
	return nil
}
