package tlsscan

import (
	"bytes"
	"crypto/mlkem"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TestOwnTLS13WithEveryGroup reads a certificate from Go's server with each
// group it has, on its own. The server encrypts the certificate with the shared
// secret, so it can be read only if both sides worked out the same one.
func TestOwnTLS13WithEveryGroup(t *testing.T) {
	for _, group := range everyGoGroup {
		config := testServerConfig(t)
		config.MinVersion = tls.VersionTLS13
		config.CurvePreferences = []tls.CurveID{group}
		conn, err := net.Dial("tcp", startFlakyServer(t, config, 1<<30))
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		chain, err := readCertificatesTLS13(conn, "localhost", nil, []uint16{uint16(group)}, []uint16{suiteAES128GCM})
		conn.Close()
		if err != nil || len(chain) != 1 {
			t.Errorf("%v: %d certificates, %v", group, len(chain), err)
		}
	}
}

// TestMLKEM768Key: Go's TLS has no ML-KEM-768 by itself, so its two halves are
// put together here. (OpenSSL's server was tried by hand.)
func TestMLKEM768Key(t *testing.T) {
	key, err := newGroupKey(groupMLKEM768)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := mlkem.NewEncapsulationKey768(key.share.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	want, ciphertext := peer.Encapsulate()
	if got, err := key.secret(ciphertext); err != nil || !bytes.Equal(got, want) {
		t.Errorf("secret %x, want %x (%v)", got, want, err)
	}
}

// TestBadGroupKeys: a server's key share that is too short, too long or not a
// key is an error, and so is a group we have no code for.
func TestBadGroupKeys(t *testing.T) {
	for _, group := range []uint16{tlsreport.GroupSecp256r1, groupX25519MLKEM768, groupSecP384r1MLKEM1024, groupMLKEM1024} {
		key, err := newGroupKey(group)
		if err != nil {
			t.Fatal(err)
		}
		for _, size := range []int{0, len(key.share.PublicKey) - 1, 5000} {
			if _, err := key.secret(make([]byte, size)); err == nil {
				t.Errorf("group %#x: a share of %d bytes was accepted", group, size)
			}
		}
	}
	key, err := newGroupKey(tlsreport.GroupSecp256r1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := key.secret(make([]byte, 65)); err == nil {
		t.Error("65 zero bytes were accepted as a P-256 key")
	}
	if _, err := newGroupKey(0x0200); !errors.Is(err, errNoGroupKey) {
		t.Errorf("ML-KEM-512: %v", err)
	}
}

// TestGroupsForFetch: the usual groups where the server takes either, else the
// first it takes that we can make a key for.
func TestGroupsForFetch(t *testing.T) {
	usual := []uint16{groupX25519MLKEM768, tlsreport.GroupX25519}
	for _, test := range []struct{ accepted, want []uint16 }{
		{nil, usual},
		{[]uint16{tlsreport.GroupSecp384r1, tlsreport.GroupX25519}, usual},
		{[]uint16{groupMLKEM1024, groupX25519MLKEM768}, usual},
		{[]uint16{0x0200}, usual}, // ML-KEM-512: nothing better to try
		{[]uint16{0x0200, groupMLKEM1024, tlsreport.GroupSecp384r1}, []uint16{groupMLKEM1024}},
	} {
		groups := []tlsreport.GroupReport{}
		for _, id := range test.accepted {
			group, _ := DescribeTLS13Group(id)
			groups = append(groups, group)
		}
		if got := groupsForFetch(groups); !slices.Equal(got, test.want) {
			t.Errorf("%#x: got %#x, want %#x", test.accepted, got, test.want)
		}
	}
}
