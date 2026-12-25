package containers

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// boltFile builds a small bbolt database for tests: a tree of
// map[string]any, where a map is a bucket and a string a value. Every bucket
// gets one page of its own, so each must fit in one page.
func boltFile(t testing.TB, tree map[string]any) []byte {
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
	config := `{"config":{"Env":["PATH=/bin","OPENSSL_CONF=/srv/o.cnf"],"WorkingDir":"/srv"},"rootfs":{"diff_ids":["` + diff1 + `","` + diff2 + `"]}}`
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
	docker := sum("a Docker container's number")
	put("io.containerd.snapshotter.v1.overlayfs/metadata.db", boltFile(t, map[string]any{"v1": map[string]any{"snapshots": map[string]any{
		"k8s.io/3/" + chain1:           map[string]any{"id": varint(1)},
		"k8s.io/4/" + chain2:           map[string]any{"id": varint(2), "parent": "k8s.io/3/" + chain1},
		"k8s.io/9/abc123def4567890":    map[string]any{"id": varint(7), "parent": "k8s.io/4/" + chain2},
		"moby/11/" + docker:            map[string]any{"id": varint(9), "parent": "moby/10/" + docker + "-init"},
		"moby/10/" + docker + "-init":  map[string]any{"id": varint(10), "parent": "moby/4/gone"},
		"k8s.io/10/unrelated-snapshot": map[string]any{"id": varint(8)},
	}}}))

	// Docker's own record has the name of its container, which may not be running.
	dockerConfig := filepath.Join(root, "var/lib/docker/containers", docker, "config.v2.json")
	if err := os.MkdirAll(filepath.Dir(dockerConfig), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dockerConfig, []byte(`{"Name":"/web"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	names := Read(root)
	snapshots := base + "/io.containerd.snapshotter.v1.overlayfs/snapshots/"
	lies := map[string]string{}
	images := []Image{}
	for _, image := range names.Images {
		if image.Container {
			lies[image.Layers[0]] = strings.Join(image.Below, " ")
		} else {
			images = append(images, image)
		}
	}
	// The second one's image is not all there, so it is not said to have one.
	if want := map[string]string{snapshots + "7/fs": snapshots + "1/fs " + snapshots + "2/fs", snapshots + "9/fs": ""}; !maps.Equal(lies, want) {
		t.Errorf("the containers' own files lie over %q, want %q", lies, want)
	}
	for path, want := range map[string]string{
		snapshots + "9/fs/etc/x": "Docker container web",
		snapshots + "7/fs/etc/x": "Kubernetes container nginx in pod default/web-1 (image docker.io/library/nginx:alpine)",
		snapshots + "1/fs/etc/x": "a layer of image docker.io/library/nginx:alpine",
		snapshots + "8/fs/etc/x": "a snapshot (8) of k3s's containerd",
	} {
		if _, is := names.Of(path); is != want {
			t.Errorf("%s: got %q, want %q", path, is, want)
		}
	}
	if len(images) != 1 || len(images[0].Layers) != 2 || images[0].Name != "containerd image docker.io/library/nginx:alpine" {
		t.Errorf("images = %+v", images)
	}
	if start := images[0].Start; !start.HasOpenSSLConf || start.OpenSSLConf != "/srv/o.cnf" || start.Folder != "/srv" {
		t.Errorf("what the image sets: %+v", start)
	}
}

// branchChain builds the damaged file of the security review: pages 1 to 15
// are branch pages, each naming the next page 255 times, and page 16 is an
// empty leaf. Its tree is only 16 deep, but a walk would visit 255^15 pages.
func branchChain(t testing.TB) []byte {
	t.Helper()
	const pageSize, levels = 4096, 16
	data := make([]byte, pageSize*(levels+1))
	meta := data[16:]
	binary.LittleEndian.PutUint32(meta, boltMagic)
	binary.LittleEndian.PutUint32(meta[4:], 2)
	binary.LittleEndian.PutUint32(meta[8:], pageSize)
	binary.LittleEndian.PutUint64(meta[16:], 1) // the root bucket is page 1
	for level := 1; level < levels; level++ {
		page := data[level*pageSize:]
		binary.LittleEndian.PutUint16(page[8:], boltBranch)
		binary.LittleEndian.PutUint16(page[10:], 255)
		for i := 0; i < 255; i++ {
			binary.LittleEndian.PutUint64(page[16+i*16+8:], uint64(level+1))
		}
	}
	binary.LittleEndian.PutUint16(data[levels*pageSize+8:], boltLeaf)
	return data
}

// TestBoltPagesVisitedAgain checks that a file naming the same pages again
// and again ends the read at once, with an error, instead of hanging the
// host scan.
func TestBoltPagesVisitedAgain(t *testing.T) {
	db, err := parseBolt(branchChain(t))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- db.root.each(func(key, value []byte, isBucket bool) {}) }()
	select {
	case err := <-done:
		if !errors.Is(err, errBolt) {
			t.Errorf("error %v, want errBolt", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the walk did not end")
	}
	if _, ok := db.root.path("v1"); ok {
		t.Error("a bucket was found after the visits ran out")
	}
}

// nestedInline builds a database whose root holds one bucket "v1", kept
// inside the root's page, which holds 40 buckets that are all the same bytes,
// each again holding 40 that are the same, five levels down: a file of 8 KB
// that names 40^5 buckets.
func nestedInline(t testing.TB) []byte {
	t.Helper()
	const pageSize, many, levels = 4096, 40, 5
	// An inline bucket's page: a leaf whose many keys all have the same
	// value, the next level's bucket (16 bytes, root 0, then its page).
	inner := make([]byte, 16)
	binary.LittleEndian.PutUint16(inner[8:], boltLeaf) // the last level: empty
	for level := 0; level < levels; level++ {
		value := append(make([]byte, 16), inner...)
		page := make([]byte, 16+16*many, 16+16*many+len(value))
		binary.LittleEndian.PutUint16(page[8:], boltLeaf)
		binary.LittleEndian.PutUint16(page[10:], many)
		for i := 0; i < many; i++ {
			at := 16 + 16*i
			binary.LittleEndian.PutUint32(page[at:], boltBucketBit)
			binary.LittleEndian.PutUint32(page[at+4:], uint32(16*many-16*i)) // from the key to the value
			binary.LittleEndian.PutUint32(page[at+12:], uint32(len(value)))
		}
		inner = append(page, value...)
	}
	data := make([]byte, 2*pageSize)
	meta := data[16:]
	binary.LittleEndian.PutUint32(meta, boltMagic)
	binary.LittleEndian.PutUint32(meta[4:], 2)
	binary.LittleEndian.PutUint32(meta[8:], pageSize)
	binary.LittleEndian.PutUint64(meta[16:], 1)
	root := make([]byte, 32)
	binary.LittleEndian.PutUint16(root[8:], boltLeaf)
	binary.LittleEndian.PutUint16(root[10:], 1)
	binary.LittleEndian.PutUint32(root[16:], boltBucketBit)
	binary.LittleEndian.PutUint32(root[20:], 16) // the key follows the element
	binary.LittleEndian.PutUint32(root[24:], 2)  // "v1"
	binary.LittleEndian.PutUint32(root[28:], uint32(16+len(inner)))
	root = append(root, "v1"...)
	root = append(append(root, make([]byte, 16)...), inner...)
	if len(root) > pageSize {
		t.Fatalf("root page of %d bytes", len(root))
	}
	copy(data[pageSize:], root)
	return data
}

// TestBoltBucketsInsideThemselves checks that buckets naming the same bytes
// again and again are stopped by the count of keys visited, as no page is
// visited twice.
func TestBoltBucketsInsideThemselves(t *testing.T) {
	db, err := parseBolt(nestedInline(t))
	if err != nil {
		t.Fatal(err)
	}
	visited := 0
	var walkAll func(b bucket, depth int)
	walkAll = func(b bucket, depth int) {
		b.buckets(func(name string, inside bucket) {
			visited++
			if depth < 6 {
				walkAll(inside, depth+1)
			}
		})
	}
	done := make(chan struct{})
	go func() { walkAll(db.root, 0); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the walk did not end")
	}
	if visited < 40 || visited > stepsAtLeast+len(nestedInline(t)) {
		t.Errorf("visited %d buckets", visited)
	}
}

// The other things containerd's databases hold: sandboxes, containers without
// Kubernetes, images pulled by digest, and files that are missing or damaged.
func TestContainerdOther(t *testing.T) {
	root := t.TempDir()
	const base = "/var/lib/containerd"
	put := func(path string, data []byte) {
		full := filepath.Join(root, base, path)
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, data, 0o644)
	}
	digest := func(text string) string {
		s := sha256.Sum256([]byte(text))
		return "sha256:" + hex.EncodeToString(s[:])
	}
	blob := func(text string) string {
		put("io.containerd.content.v1.content/blobs/sha256/"+strings.TrimPrefix(digest(text), "sha256:"), []byte(text))
		return digest(text)
	}
	image := func(layer string) map[string]any { // with one layer
		config := blob(`{"rootfs":{"diff_ids":["` + digest(layer) + `"]}}`)
		return map[string]any{"target": map[string]any{"digest": blob(`{"config":{"digest":"` + config + `"}}`)}}
	}
	missing := map[string]any{"target": map[string]any{"digest": digest("not there")}}
	container := func(kind, key string) map[string]any {
		return map[string]any{"snapshotKey": key, "image": "img:1", "labels": map[string]any{"io.cri-containerd.kind": kind, "io.kubernetes.pod.name": "p", "io.kubernetes.pod.namespace": "ns", "io.kubernetes.container.name": "c"}}
	}
	put("io.containerd.metadata.v1.bolt/meta.db", boltFile(t, map[string]any{"v1": map[string]any{
		"k8s.io": map[string]any{
			"containers": map[string]any{"box": container("sandbox", "box"), "app": container("container", "app")},
			"images": map[string]any{
				"zot.io/a@sha256:1": image("a"), "sha256:a": image("a"), "sha256:only": image("b"), "sha256:only2": image("b"),
				"c:1": image("c"), "c:2": image("c"), "d:1": image("c"), "e:1": image("c"), "f@sha256:2": image("c"), "gone:1": missing, "unpacked:1": image("not unpacked"),
				"odd:1": map[string]any{"target": map[string]any{"digest": "md5:12"}}, "odd:2": map[string]any{"target": map[string]any{"digest": "sha256:../../x"}}, "odd:3": map[string]any{"x": "y"},
				"loop:1": map[string]any{"target": map[string]any{"digest": blob("not JSON")}},
			},
		},
		"moby": map[string]any{"containers": map[string]any{"0123456789abcdef": map[string]any{"snapshotKey": "plain"}, "bare": map[string]any{"snapshotKey": "withimage", "image": "img:2"}}, "images": map[string]any{"a@sha256:1": image("a")}},
	}}))
	varint := func(n uint64) string { return string(binary.AppendUvarint(nil, n)) }
	id := func(n uint64) map[string]any { return map[string]any{"id": varint(n)} }
	put("io.containerd.snapshotter.v1.overlayfs/metadata.db", boltFile(t, map[string]any{"v1": map[string]any{"snapshots": map[string]any{
		"k8s.io/1/" + digest("a"): id(1), "k8s.io/2/" + digest("b"): id(2), "k8s.io/3/" + digest("c"): id(300), "k8s.io/4/box": id(4), "k8s.io/5/app": id(5),
		"moby/6/plain": id(6), "moby/7/withimage": id(7), "k8s.io/8/app": map[string]any{"other": "x"}, "moby/9/app": map[string]any{"id": ""}, "short": id(10),
	}}}))
	put("io.containerd.snapshotter.v1.damaged/metadata.db", []byte("no database"))
	put("io.containerd.snapshotter.v1.empty/metadata.db", boltFile(t, map[string]any{"v2": map[string]any{}}))

	names := Read(root)
	snapshots := base + "/io.containerd.snapshotter.v1.overlayfs/snapshots/"
	for number, want := range map[string]string{
		"1": "a layer of image zot.io/a@sha256:1", "2": "a layer of image sha256:only", "300": "a layer of images c:1, c:2, d:1 and others",
		"4": "the sandbox of Kubernetes pod ns/p", "5": "Kubernetes container c in pod ns/p (image img:1)", "6": "container 0123456789ab", "7": "container bare (image img:2)",
	} {
		if _, is := names.Of(snapshots + number + "/fs/x"); is != want && !(number == "1" && is == "a layer of image sha256:a") {
			t.Errorf("%s: %q, want %q", number, is, want)
		}
	}
	got := []string{}
	for _, image := range names.Images {
		if image.Container {
			continue
		}
		got = append(got, strings.TrimPrefix(image.Name, "containerd image ")+" "+strings.ReplaceAll(strings.Join(image.Layers, " "), snapshots, ""))
	}
	if want := "c:1 300/fs,c:2 300/fs,d:1 300/fs,e:1 300/fs,sha256:only 2/fs,zot.io/a@sha256:1 1/fs"; strings.Join(got, ",") != want {
		t.Errorf("images %s\nwant   %s", strings.Join(got, ","), want)
	}
	// No database, or one of something else.
	put("io.containerd.metadata.v1.bolt/meta.db", boltFile(t, map[string]any{"v9": map[string]any{}}))
	if names := Read(root); len(names.Images) != 0 {
		t.Errorf("images of another version's database: %+v", names.Images)
	}
}

// The newer of the two meta pages counts, and one that is damaged does not.
func TestBoltMetaPages(t *testing.T) {
	data := boltFile(t, map[string]any{"new": "1"})
	leaf := binary.LittleEndian.Uint64(data[16+16:])
	empty := append(slices.Clone(data), make([]byte, 4096)...) // one more page: an empty leaf
	binary.LittleEndian.PutUint16(empty[len(data)+8:], boltLeaf)
	keys := func(edit func(data []byte)) string {
		changed := slices.Clone(empty)
		edit(changed)
		db, err := parseBolt(changed)
		if err != nil {
			return err.Error()
		}
		found := ""
		if err := db.root.each(func(key, value []byte, isBucket bool) { found += string(key) }); err != nil {
			return err.Error()
		}
		return found
	}
	meta0, meta1 := 16, 4096+16
	page := func(meta int, id uint64) func([]byte) {
		return func(d []byte) { binary.LittleEndian.PutUint64(d[meta+16:], id) }
	}
	last := uint64(len(data) / 4096)
	for name, test := range map[string]struct {
		edit func([]byte)
		want string
	}{
		"as made":           {func([]byte) {}, "new"},
		"the older differs": {page(meta0, last), "new"},
		"the newer differs": {page(meta1, last), ""},
		"the first is newer": {func(d []byte) {
			page(meta1, last)(d)
			binary.LittleEndian.PutUint64(d[meta0+48:], 9)
		}, "new"},
		"the newer is damaged":      {func(d []byte) { page(meta1, last)(d); d[meta1] = 0 }, "new"},
		"another version":           {func(d []byte) { d[meta0+4], d[meta1+4] = 1, 1 }, errBolt.Error()},
		"an odd page size":          {func(d []byte) { d[meta0+8], d[meta1+8] = 1, 1 }, errBolt.Error()},
		"a page past the end":       {func(d []byte) { page(meta0, 99)(d); page(meta1, 99)(d) }, errBolt.Error()},
		"a page of another kind":    {func(d []byte) { d[int(leaf)*4096+8] = 16 }, errBolt.Error()},
		"a key past the page's end": {func(d []byte) { d[int(leaf)*4096+16+9] = 0xff }, errBolt.Error()},
	} {
		if got := keys(test.edit); got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}
