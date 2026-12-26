package truststore

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/subject"
)

// noted keeps what the disk search was told to note.
type noted map[subject.Topic][]string

func (n noted) Note(topic subject.Topic, path string) { n[topic] = append(n[topic], path) }
func (noted) Unreadable()                             {}

// TestInspect walks a small folder as the disk search does.
func TestInspect(t *testing.T) {
	root := t.TempDir()
	file := func(path string) string {
		full := filepath.Join(root, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		return full
	}
	file("a.crt")
	file("d/overlay2/abc/diff/etc/ssl/cert.pem") // the system's in a container
	inContainer := file("d/overlay2/abc/diff/cacert.pem")
	if err := os.MkdirAll(filepath.Join(root, "folder", "cacert.pem"), 0o755); err != nil {
		t.Fatal(err)
	}
	want := noted{
		BundleTopic:   {file("c/cacert.pem"), inContainer},
		RubyGemsTopic: {file("c/rubygems/ssl_certs/host/root.pem")},
	}
	found := noted{}
	search := Collector{}.Search(nil, root, found)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err == nil {
			search.Inspect(path, path, entry)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(found, want) {
		t.Errorf("noted %v\nwant  %v", found, want)
	}
}
