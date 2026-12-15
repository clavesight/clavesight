package hostreport

import (
	"testing"
)

func TestGroupParts(t *testing.T) {
	part := func(path, answer string) PQPart {
		return PQPart{Protocol: "TLS", What: "BoringSSL in msedge.dll", PostQuantum: answer, Why: "x", Path: path}
	}
	groups := GroupParts([]PQPart{part(`C:\a\msedge.dll`, "yes"), part(`C:\b\MSEDGE.DLL`, "yes"),
		part(`C:\c\msedge.dll`, "no"), part(`C:\d\other.dll`, "yes")})
	if len(groups) != 3 || groups[0].Copies() != " (and 1 more copy)" || groups[1].Copies() != "" {
		t.Errorf("%+v", groups)
	}
}
