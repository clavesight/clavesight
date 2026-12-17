package running

import "testing"

func TestLocalAddress(t *testing.T) {
	const table = `Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 10.88.0.0/16 2 0 2
        |-- 10.88.0.0
           /16 link UNICAST
        |-- 10.88.0.2
           /32 host LOCAL
        |-- 10.88.255.255
           /32 link BROADCAST
     +-- 127.0.0.0/8 2 0 2
        |-- 127.0.0.1
           /32 host LOCAL
Local:
  +-- 0.0.0.0/0 3 0 5
        |-- 10.88.0.2
           /32 host LOCAL
`
	if got := localAddress(table); got != "10.88.0.2" {
		t.Errorf("got %q", got)
	}
	for _, none := range []string{"", "garbage", "|-- 127.0.0.1\n   /32 host LOCAL\n", "/32 host LOCAL\n", "|-- not-an-ip\n/32 host LOCAL"} {
		if got := localAddress(none); got != "" {
			t.Errorf("%q: got %q", none, got)
		}
	}
}

func FuzzLocalAddress(f *testing.F) {
	f.Add("|-- 10.0.0.1\n/32 host LOCAL")
	f.Fuzz(func(t *testing.T, text string) { localAddress(text) })
}
