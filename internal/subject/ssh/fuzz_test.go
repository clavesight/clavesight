package ssh

// Fuzz tests: they feed the code that reads an SSH server's or client's
// opening messages, and SSH public keys, with random changes of real ones,
// to find input that makes it crash (a "panic"), hang or use too much
// memory. The other side, or a key file on a scanned machine, can hold
// anything at all.
//
// "go test" runs each fuzz test only on its starting inputs (and on any
// input saved in testdata/fuzz after an earlier find). To search for new
// problems, run one test at a time, for example:
//
//	go test ./internal/subject/ssh -run '^$' -fuzz '^FuzzServerHello$' -fuzztime 5m

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/clavesight/clavesight/internal/scan/protocols/sshkey"
)

// FuzzServerHello checks the reading of a server's banner and KEXINIT, the
// way a scan reads them (see readServerHello).
func FuzzServerHello(f *testing.F) {
	server, _ := captureSSH(f)
	f.Add(server)
	f.Add([]byte("a line before the banner\r\nSSH-2.0-test\r\n"))
	f.Fuzz(func(t *testing.T, reply []byte) {
		reader := bufio.NewReader(bytes.NewReader(reply))
		banner, err := readBanner(reader)
		if err != nil || (!strings.HasPrefix(banner, "SSH-2.0-") && !strings.HasPrefix(banner, "SSH-1.99-")) {
			return
		}
		payload, err := readPacket(reader)
		if err != nil {
			return
		}
		if kex, err := parseKexInit(payload); err == nil {
			describeKexInit(kex)
		}
	})
}

// FuzzClientHello checks listening mode's reading of an SSH client's banner
// and KEXINIT.
func FuzzClientHello(f *testing.F) {
	_, client := captureSSH(f)
	f.Add(client)
	f.Fuzz(func(t *testing.T, hello []byte) {
		ScanClient(bufio.NewReader(bytes.NewReader(hello)), io.Discard)
	})
}

// FuzzPublicKey checks the reading of SSH public keys, in the text form of
// a .pub or authorized_keys file and in the binary form inside private key
// files. The host scan reads both from the machine's disk.
func FuzzPublicKey(f *testing.F) {
	_, ed25519Key, _ := ed25519.GenerateKey(rand.Reader)
	ecdsaKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	for _, key := range []any{ed25519Key.Public(), ecdsaKey.Public(), rsaKey.Public()} {
		public, err := ssh.NewPublicKey(key)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(ssh.MarshalAuthorizedKey(public))
		f.Add(public.Marshal())
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		sshkey.ParseFile(data)
		sshkey.ParseBlob(data)
	})
}

// captureSSH runs the start of a real SSH handshake between the SSH client
// and server of golang.org/x/crypto/ssh, and returns the bytes each side
// sent in the first second: its banner and its KEXINIT, and perhaps more.
// They make realistic starting points for the fuzz tests.
func captureSSH(f *testing.F) (serverSent, clientSent []byte) {
	f.Helper()
	clientSide, serverSide := loopbackPair(f)
	serverCopy := &recordingConn{Conn: serverSide}
	clientCopy := &recordingConn{Conn: clientSide}
	deadline := time.Now().Add(time.Second)
	serverSide.SetDeadline(deadline)
	clientSide.SetDeadline(deadline)

	config := &ssh.ServerConfig{NoClientAuth: true}
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromSigner(hostKey)
	if err != nil {
		f.Fatal(err)
	}
	config.AddHostKey(signer)
	done := make(chan bool)
	go func() {
		ssh.NewServerConn(serverCopy, config)
		close(done)
	}()
	ssh.NewClientConn(clientCopy, "server.test:22", &ssh.ClientConfig{User: "test", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	<-done
	return serverCopy.copy(), clientCopy.copy()
}

// recordingConn keeps a copy of everything written to the connection.
type recordingConn struct {
	net.Conn
	written bytes.Buffer
}

func (c *recordingConn) Write(data []byte) (int, error) {
	c.written.Write(data)
	return c.Conn.Write(data)
}

func (c *recordingConn) copy() []byte { return bytes.Clone(c.written.Bytes()) }
