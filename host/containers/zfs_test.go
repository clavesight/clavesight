package containers

import "testing"

func TestParseDatasets(t *testing.T) {
	got := parseDatasets("tank\t/tank\tyes\ntank/incus/containers\tlegacy\tno\ntank/incus/containers/web1\tlegacy\tno\n" +
		"tank/incus/containers/db\tlegacy\tyes\ntank/incus/deleted/containers/x\tlegacy\tno\ntank/incus/images/abc\tlegacy\tno\n")
	if len(got) != 2 || got[0].Container != "web1" || got[0].Mounted || !got[1].Mounted {
		t.Fatalf("%+v", got)
	}
	if _, is := (&Names{}).Of(got[0].Path() + "/rootfs/usr/lib/x"); is != "Incus container web1" {
		t.Errorf("%q", is)
	}
}
