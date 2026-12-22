package vnc

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
)

// TestSummary: what a VNC server offers beside its post-quantum TLS decides
// whether that is a fallback (classical encryption) or no encryption at all.
func TestSummary(t *testing.T) {
	tls := &tlsreport.Report{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}}}
	tls.KeyExchange.TLS13Groups = []tlsreport.GroupReport{{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}}
	veNCrypt, certificate := vncreport.DescribeType(vncreport.TypeVeNCrypt), vncreport.DescribeSubtype(261)
	for _, c := range []struct {
		name  string
		other []vncreport.TypeReport
		want  string
	}{
		{"nothing else", nil, judgement.PQOnly},
		{"a marker, which is no way in", []vncreport.TypeReport{vncreport.DescribeType(116)}, judgement.PQOnly},
		{"RSA-AES", []vncreport.TypeReport{vncreport.DescribeType(vncreport.TypeRSAAES)}, judgement.PQWithFallback},
		{"anonymous TLS", []vncreport.TypeReport{vncreport.DescribeSubtype(258)}, judgement.PQWithFallback},
		{"no login and no encryption", []vncreport.TypeReport{vncreport.DescribeType(vncreport.TypeNone)}, judgement.EncryptionOptional},
		{"a password only", []vncreport.TypeReport{vncreport.DescribeType(vncreport.TypePassword)}, judgement.EncryptionOptional},
		{"RSA-AES for the login only", []vncreport.TypeReport{vncreport.DescribeType(vncreport.TypeRSAAESne)}, judgement.EncryptionOptional},
		{"VeNCrypt Plain", []vncreport.TypeReport{vncreport.DescribeSubtype(256)}, judgement.EncryptionOptional},
	} {
		report := &netreport.Server{TLS: tls, VNC: &vncreport.Report{SecurityTypes: append([]vncreport.TypeReport{veNCrypt, certificate}, c.other...)}}
		if got := (Subject{}).Summary(report); got.KeyExchange.State != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got.KeyExchange, c.want)
		}
	}
}
