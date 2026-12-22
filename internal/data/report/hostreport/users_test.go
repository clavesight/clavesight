package hostreport

import "testing"

// The text for people is cut short; the lists it comes from are not.
func TestUsedBy(t *testing.T) {
	many := PQPart{Programs: []string{"a", "b", "c", "d", "e", "f", "g"}, Ports: []int{1, 2, 3, 4, 5, 6, 7, 8, 9}}
	for want, part := range map[string]PQPart{
		"":                                     {},
		"curl":                                 {Programs: []string{"curl"}},
		"nginx, postfix; listening on 25, 443": {Programs: []string{"nginx", "postfix"}, Ports: []int{25, 443}},
		"charon; listening on UDP 500, 4500":   {Programs: []string{"charon"}, UDPPorts: []int{500, 4500}},
		"dtls-server; listening on 443 and on UDP 443":                        {Programs: []string{"dtls-server"}, Ports: []int{443}, UDPPorts: []int{443}},
		"a, b, c, d, e, and 2 more; listening on 1, 2, 3, 4, 5, 6, 7, 8, ...": many,
	} {
		if got := part.UsedBy(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if len(many.Programs) != 7 || many.Programs[5] != "f" {
		t.Errorf("the list itself was changed: %v", many.Programs)
	}
}
