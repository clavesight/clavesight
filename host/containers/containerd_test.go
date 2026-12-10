package containers

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// boltFile builds a small bbolt database for tests: a tree of
// map[string]any, where a map is a bucket and a string a value. Every bucket
// gets one page of its own, so each must fit in one page.
func boltFile(t *testing.T, tree map[string]any) []byte {
	const pageSize = 4096
	pages := [][]byte{make([]byte, pageSize), make([]byte, pageSize)} // the two meta pages
	var add func(bucket map[string]any) uint64
	add = func(bucket map[string]any) uint64 {
		keys := make([]string, 0, len(bucket))
		for key := range bucket {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		values := make([][]byte, len(keys))
		flags := make([]uint32, len(keys))
		for i, key := range keys {
			switch v := bucket[key].(type) {
			case string:
				values[i] = []byte(v)
			case map[string]any:
				value := make([]byte, 16)
				binary.LittleEndian.PutUint64(value, add(v))
				values[i], flags[i] = value, 1
			}
		}
		page := make([]byte, pageSize)
		id := uint64(len(pages))
		binary.LittleEndian.PutUint64(page, id)
		binary.LittleEndian.PutUint16(page[8:], 2) // leaf
		binary.LittleEndian.PutUint16(page[10:], uint16(len(keys)))
		data := 16 + 16*len(keys)
		for i, key := range keys {
			at := 16 + 16*i
			binary.LittleEndian.PutUint32(page[at:], flags[i])
			binary.LittleEndian.PutUint32(page[at+4:], uint32(data-at))
			binary.LittleEndian.PutUint32(page[at+8:], uint32(len(key)))
			binary.LittleEndian.PutUint32(page[at+12:], uint32(len(values[i])))
			data += copy(page[data:], key)
			data += copy(page[data:], values[i])
		}
		if data > pageSize {
			t.Fatal("test bucket too large")
		}
		pages = append(pages, page)
		return id
	}
	root := add(tree)
	for i := 0; i < 2; i++ {
		meta := pages[i][16:]
		binary.LittleEndian.PutUint64(pages[i], uint64(i))
		binary.LittleEndian.PutUint16(pages[i][8:], 4)
		binary.LittleEndian.PutUint32(meta, boltMagic)
		binary.LittleEndian.PutUint32(meta[4:], 2)
		binary.LittleEndian.PutUint32(meta[8:], pageSize)
		binary.LittleEndian.PutUint64(meta[16:], root)
		binary.LittleEndian.PutUint64(meta[48:], uint64(i+1)) // transaction numbers
	}
	return []byte(strings.Join(func() []string {
		out := []string{}
		for _, p := range pages {
			out = append(out, string(p))
		}
		return out
	}(), ""))
}

func TestReadBolt(t *testing.T) {
	data := boltFile(t, map[string]any{"v1": map[string]any{"a": map[string]any{"k": "value"}, "b": "plain"}})
	db, err := parseBolt(data)
	if err != nil {
		t.Fatal(err)
	}
	inside, ok := db.root.path("v1", "a")
	if !ok {
		t.Fatal("bucket not found")
	}
	if v, _ := inside.value("k"); v != "value" {
		t.Errorf("value = %q", v)
	}
	if _, ok := db.root.path("v1", "missing"); ok {
		t.Error("found a bucket that is not there")
	}
	if _, err := parseBolt(data[:100]); err == nil {
		t.Error("a short file was accepted")
	}
	// A damaged page must end the read, not loop or crash.
	damaged := append([]byte{}, data...)
	for i := 2 * 4096; i < len(damaged); i += 97 {
		damaged[i] ^= 0xff
	}
	if db, err := parseBolt(damaged); err == nil {
		db.root.each(func(key, value []byte, isBucket bool) {})
	}
}

// TestContainerdNames builds the files k3s keeps and checks what a
// container's folder and a layer's folder are called.
func TestContainerdNames(t *testing.T) {
	root := t.TempDir()
	base := "/var/lib/rancher/k3s/agent/containerd"
	put := func(path string, data []byte) {
		full := filepath.Join(root, base, path)
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, data, 0o644)
	}
	sum := func(text string) string {
		s := sha256.Sum256([]byte(text))
		return hex.EncodeToString(s[:])
	}
	// An image with two layers: config -> manifest -> index.
	diff1, diff2 := "sha256:"+sum("layer one"), "sha256:"+sum("layer two")
	chain1 := diff1
	chain2 := "sha256:" + sum(chain1+" "+diff2)
	config := `{"rootfs":{"diff_ids":["` + diff1 + `","` + diff2 + `"]}}`
	manifest := `{"config":{"digest":"sha256:` + sum(config) + `"}}`
	index := `{"manifests":[{"digest":"sha256:` + sum(manifest) + `"}]}`
	for _, blob := range []string{config, manifest, index} {
		put("io.containerd.content.v1.content/blobs/sha256/"+sum(blob), []byte(blob))
	}

	put("io.containerd.metadata.v1.bolt/meta.db", boltFile(t, map[string]any{"v1": map[string]any{"k8s.io": map[string]any{
		"containers": map[string]any{"abc123def4567890": map[string]any{
			"image":       "docker.io/library/nginx:alpine",
			"snapshotKey": "abc123def4567890",
			"labels": map[string]any{
				"io.kubernetes.container.name": "nginx",
				"io.kubernetes.pod.name":       "web-1",
				"io.kubernetes.pod.namespace":  "default",
			},
		}},
		"images": map[string]any{
			"docker.io/library/nginx:alpine": map[string]any{"target": map[string]any{"digest": "sha256:" + sum(index)}},
			"sha256:0000":                    map[string]any{"target": map[string]any{"digest": "sha256:" + sum(index)}},
		},
	}}}))
	varint := func(n uint64) string { return string(binary.AppendUvarint(nil, n)) }
	put("io.containerd.snapshotter.v1.overlayfs/metadata.db", boltFile(t, map[string]any{"v1": map[string]any{"snapshots": map[string]any{
		"k8s.io/3/" + chain1:           map[string]any{"id": varint(1)},
		"k8s.io/4/" + chain2:           map[string]any{"id": varint(2)},
		"k8s.io/9/abc123def4567890":    map[string]any{"id": varint(7)},
		"k8s.io/10/unrelated-snapshot": map[string]any{"id": varint(8)},
	}}}))

	names := Read(root)
	snapshots := base + "/io.containerd.snapshotter.v1.overlayfs/snapshots/"
	for path, want := range map[string]string{
		snapshots + "7/fs/etc/x": "Kubernetes container nginx in pod default/web-1 (image docker.io/library/nginx:alpine)",
		snapshots + "1/fs/etc/x": "a layer of image docker.io/library/nginx:alpine",
		snapshots + "8/fs/etc/x": "a snapshot (8) of k3s's containerd",
	} {
		if _, is := names.Of(path); is != want {
			t.Errorf("%s: got %q, want %q", path, is, want)
		}
	}
	if len(names.Images) != 1 || len(names.Images[0].Layers) != 2 || names.Images[0].Name != "containerd image docker.io/library/nginx:alpine" {
		t.Errorf("images = %+v", names.Images)
	}
}
