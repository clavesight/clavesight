package certfiles

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// TestPresent has a machine with only one of the things the section shows: each
// alone is enough for it to appear.
func TestPresent(t *testing.T) {
	if (Subject{}).Present(&hostreport.Report{}) {
		t.Error("nothing: present")
	}
	for name, report := range map[string]*hostreport.Report{
		"certificate files":     {CertificateFiles: []certreport.CertificateFile{{}}},
		"files left out":        {FilesLeftOut: []certreport.FilesLeftOut{{}}},
		"key files":             {KeyFiles: []certreport.KeyFile{{}}},
		"store certificates":    {StoreCertificates: []certreport.CertificateFile{{}}},
		"certificates left out": {StoreCertificatesLeftOut: []certreport.StoreLeftOut{{}}},
	} {
		if !(Subject{}).Present(report) {
			t.Errorf("only %s: not present", name)
		}
	}
}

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
	file("readme.txt")
	// A folder is not a certificate, whatever its name.
	if err := os.Mkdir(filepath.Join(root, "folder.pem"), 0o755); err != nil {
		t.Fatal(err)
	}
	want := noted{
		FileTopic:                     {file("a.crt"), file("b/id_ed25519"), file("b/server.key")},
		leftOutTopic + leftTrustLists: {file("c/cacert.pem"), file("c/rubygems/ssl_certs/host/root.pem")},
		leftOutTopic + leftContainers: {file("d/overlay2/abc/diff/e.crt")},
	}
	found := noted{}
	search := Subject{}.Search(nil, root, found)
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
