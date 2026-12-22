package wincrypto

import (
	"reflect"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/windowsreport"
)

func TestCapabilities(t *testing.T) {
	got := Capabilities([]windowsreport.CNGAlgorithm{{Name: "RSA"}, {Name: "ML-KEM"}, {Name: "ML-DSA"}})
	if want := []string{"ML-KEM", "ML-DSA"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := Capabilities([]windowsreport.CNGAlgorithm{{Name: "ECDH_P256"}}); len(got) != 0 {
		t.Errorf("got %v, want none", got)
	}
}
