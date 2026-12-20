package containers

// Fuzz tests: they feed the reading of containerd's databases (bolt files)
// with random changes of a real-shaped one, to find input that makes it
// crash (a "panic"), hang or use too much memory. The databases are
// containerd's own, but a damaged file must not stop the host scan.
//
// "go test" runs the fuzz test only on its starting input (and on any
// input saved in testdata/fuzz after an earlier find). To search for new
// problems, run:
//
//	go test ./host/containers -run '^$' -fuzz '^FuzzBolt$' -fuzztime 5m

import "testing"

// FuzzBolt checks the reading of a bolt database and the walk through its
// buckets (folders of keys), as containerd.go reads them.
func FuzzBolt(f *testing.F) {
	f.Add(boltFile(f, map[string]any{"v1": map[string]any{
		"k8s.io":    map[string]any{"containers": map[string]any{"web": map[string]any{"image": "nginx"}}},
		"snapshots": map[string]any{"k8s.io/1/sha256:aa": map[string]any{"id": "\x05"}},
	}}))
	f.Add(branchChain(f))  // pages named again and again (TestBoltPagesVisitedAgain)
	f.Add(nestedInline(f)) // buckets inside themselves (TestBoltBucketsInsideThemselves)
	f.Fuzz(func(t *testing.T, data []byte) {
		db, err := parseBolt(data)
		if err != nil {
			return
		}
		walk(db.root, 0)
	})
}

// walk reads every key of a bucket and of the buckets inside it, down to
// a depth well past any containerd uses.
func walk(b bucket, depth int) {
	if depth > 6 {
		return
	}
	b.buckets(func(name string, inside bucket) {
		inside.value("id")
		walk(inside, depth+1)
	})
}
