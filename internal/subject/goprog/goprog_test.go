package goprog

import (
	"os"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/settingreport"
)

// statuses gives "name=status (setting)" for each check.
func statuses(list []settingreport.Check) string {
	parts := []string{}
	for _, c := range list {
		parts = append(parts, c.Name+"="+c.Status+" ("+c.Setting+")")
	}
	return strings.Join(parts, "; ")
}

func TestDefaults(t *testing.T) {
	// Docker's defaults: built with Go 1.24.4, but its old go.mod line
	// keeps older behaviour (real values from /usr/bin/docker).
	docker := parseGODEBUG("asynctimerchan=1,rsa1024min=0,tls10server=1,tls3des=1,tlsmlkem=0,tlsrsakex=1,tlsunsafeekm=1,x509usepolicies=0")
	if capability, primitive := catalogue.GoTLS(24, docker); capability != "" || primitive != catalogue.GoWithout {
		t.Errorf("Docker post-quantum: %q %s", capability, primitive)
	}
	want := "TLS 1.0 and 1.1 as a server=allowed (tls10server=1); RSA key exchange (TLS_RSA cipher suites)=allowed (tlsrsakex=1); " +
		"3DES cipher suites=allowed (tls3des=1); SHA-1 certificate signatures=disabled (Go 1.24 default); " +
		"SHA-1 signatures in TLS 1.2=allowed (Go 1.24 default); RSA keys under 1024 bits=allowed (rsa1024min=0)"
	if got := statuses(checks(24, docker)); got != want {
		t.Errorf("Docker checks:\n got %s\nwant %s", got, want)
	}

	// A current program with no GODEBUG changes.
	if capability, primitive := catalogue.GoTLS(26, map[string]string{}); primitive != catalogue.GoMLKEM || capability == "" {
		t.Errorf("Go 1.26: %q %s", capability, primitive)
	}
	for _, c := range checks(26, map[string]string{}) {
		if c.Status != "disabled" {
			t.Errorf("Go 1.26 allows %s", c.Name)
		}
	}

	// Go 1.23 offers the Kyber draft unless tlskyber=0; Go 1.21 has
	// nothing post-quantum and allows TLS 1.0 for servers.
	if _, primitive := catalogue.GoTLS(23, map[string]string{}); primitive != catalogue.GoKyberDraft {
		t.Errorf("Go 1.23: %s", primitive)
	}
	if _, primitive := catalogue.GoTLS(23, map[string]string{"tlskyber": "0"}); primitive != catalogue.GoWithout {
		t.Errorf("Go 1.23 with tlskyber=0: %s", primitive)
	}
	if got := statuses(checks(21, map[string]string{})); !strings.HasPrefix(got, "TLS 1.0 and 1.1 as a server=allowed (Go 1.21 default)") {
		t.Errorf("Go 1.21: %s", got)
	}
	// x509sha1=1 no longer works from Go 1.24.
	if got := statuses(checks(23, map[string]string{"x509sha1": "1"})); !strings.Contains(got, "SHA-1 certificate signatures=allowed (x509sha1=1)") {
		t.Errorf("Go 1.23 x509sha1=1: %s", got)
	}
}

func TestReadThisProgram(t *testing.T) {
	// The test program is itself a Go program.
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	program, isGo := Read(self)
	if !isGo || !strings.HasPrefix(program.GoVersion, "go1.") {
		t.Errorf("test program: %+v %v", program, isGo)
	}
	// A text file is not a Go program.
	if _, isGo := Read("goprog.go"); isGo {
		t.Error("source file taken as a Go program")
	}
}

func TestContainsText(t *testing.T) {
	// Text is found wherever it is, also across the end of the first block
	// (a megabyte and the text's length) or the second.
	const text = "crypto/tls.(*Conn)"
	path := t.TempDir() + "/file"
	const block = 1<<20 + len(text)
	for _, at := range []int{0, block - len(text), block - 5, block, block + 1<<20 - 5, 3<<20 - len(text)} {
		data := make([]byte, 3<<20)
		copy(data[at:], text)
		os.WriteFile(path, data, 0o644)
		if !containsText(path, []byte(text)) {
			t.Errorf("text at %d not found", at)
		}
	}
	if containsText(path, []byte("not there")) {
		t.Error("missing text found")
	}
}
