package containers

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRunningLabels(t *testing.T) {
	root := t.TempDir()
	for id, text := range map[string]string{
		"a-running": `{"State":{"Running":true},"Config":{"Env":["PASSWORD=x"],"Labels":{"site.rule":"one","site.users":"admin:secret"}}}`,
		"b-stopped": `{"State":{"Running":false},"Config":{"Labels":{"site.rule":"two"}}}`,
		"c-others":  `{"State":{"Running":true},"Config":{"Labels":{"maintainer":"x"}}}`,
		"d-none":    `{"State":{"Running":true},"Config":{"Labels":null}}`,
		"e-odd":     `{"State":{"Running":true},"Config":{"Labels":["site.rule"]}}`,
		"f-broken":  `{"State":`,
		"g-running": `{"Config":{"Labels":{"site.rule":"three"}},"State":{"Running":true}}`,
	} {
		file := filepath.Join(root, "var/lib/docker/containers", id, "config.v2.json")
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	wanted := func(name string) bool { return strings.HasSuffix(name, ".rule") }
	want := []map[string]string{{"site.rule": "one"}, {"site.rule": "three"}}
	if got := RunningLabels(root, wanted); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := RunningLabels(t.TempDir(), wanted); len(got) != 0 {
		t.Errorf("without Docker: %v", got)
	}
}
