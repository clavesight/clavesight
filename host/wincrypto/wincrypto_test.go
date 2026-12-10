package wincrypto

import (
	"reflect"
	"testing"
)

func TestCapabilities(t *testing.T) {
	got := Capabilities([]Algorithm{{"RSA", "encryption"}, {"ML-KEM", "key encapsulation"}, {"ML-DSA", "signature"}})
	if want := []string{"ML-KEM", "ML-DSA"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := Capabilities([]Algorithm{{"ECDH_P256", "key agreement"}}); len(got) != 0 {
		t.Errorf("got %v, want none", got)
	}
}
