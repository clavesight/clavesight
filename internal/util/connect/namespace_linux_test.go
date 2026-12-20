package connect

// Entering a network namespace needs root, which a test does not have. So
// the test starts itself again as root of a new user namespace, where it
// may make and enter network namespaces of its own (TestNamespace starts
// TestInsideNamespaces). Where the system does not let a user do that, the
// test is skipped. Some refuse at the start; Ubuntu lets the user namespace
// be made and then refuses everything it was made for.
//
// The second copy then has two networks, each with nothing but a loopback:
//
//   - its own, where nothing listens and the loopback is left down;
//   - another, made on a thread kept for it, where a TCP and a UDP service
//     listen on 127.0.0.1.
//
// A connection reaches those services only if it was really made inside.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// insideEnv marks the copy of the test that runs in its own namespaces.
const insideEnv = "CLAVESIGHT_TEST_INSIDE_NAMESPACES"

func TestNamespace(t *testing.T) {
	command := exec.Command(os.Args[0], "-test.run=^TestInsideNamespaces$", "-test.v")
	command.Env = append(os.Environ(), insideEnv+"=1")
	command.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	out, err := command.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err != nil && !errors.As(err, &exit):
		t.Skipf("this system does not let the test make namespaces: %v", err)
	case err != nil:
		t.Fatalf("the test inside the namespaces failed:\n%s", out)
	case strings.Contains(string(out), "--- SKIP: TestInsideNamespaces"):
		t.Skipf("this system does not let the test use namespaces:\n%s", out)
	case !strings.Contains(string(out), "--- PASS: TestInsideNamespaces"):
		t.Fatalf("the test inside the namespaces did not run:\n%s", out)
	}
}

func TestInsideNamespaces(t *testing.T) {
	if os.Getenv(insideEnv) == "" {
		t.Skip("run by TestNamespace, in namespaces of its own")
	}
	path, tcp, udp := otherNetwork(t)
	const wait = 2 * time.Second

	namespace, err := OpenNamespace(path)
	if err != nil {
		t.Fatalf("OpenNamespace: %v", err)
	}
	defer namespace.Close()
	if namespace.IsOurs() {
		t.Fatal("IsOurs is true for another namespace")
	}

	// Many at once, as a scan makes them, and each on a thread of its own.
	var group sync.WaitGroup
	for range 50 {
		group.Add(1)
		go func() {
			defer group.Done()
			conn, err := namespace.Dial("tcp", tcp, wait)
			if err != nil {
				t.Errorf("Dial inside: %v", err)
				return
			}
			defer conn.Close()
			if greeting, _ := io.ReadAll(conn); string(greeting) != "inside" {
				t.Errorf("the service inside sent %q, want %q", greeting, "inside")
			}
		}()
	}
	group.Wait()

	// A UDP socket made inside reaches the UDP service inside.
	socket, err := namespace.ListenPacket()
	if err != nil {
		t.Fatalf("ListenPacket inside: %v", err)
	}
	defer socket.Close()
	to, _ := net.ResolveUDPAddr("udp", udp)
	socket.SetDeadline(time.Now().Add(wait))
	if _, err := socket.WriteTo([]byte("ping"), to); err != nil {
		t.Fatalf("sending from the socket made inside: %v", err)
	}
	reply := make([]byte, 16)
	if n, _, err := socket.ReadFrom(reply); err != nil || string(reply[:n]) != "ping" {
		t.Fatalf("the UDP service inside answered %q, %v", reply[:n], err)
	}

	// A name is refused, not looked up outside.
	if _, err := namespace.Dial("tcp", "localhost:80", wait); !errors.Is(err, errNotAnAddress) {
		t.Errorf("Dial with a name: %v, want errNotAnAddress", err)
	}

	// No thread was left inside: from here on, on whichever thread a
	// goroutine lands, the service is out of reach again.
	for range 4 * runtime.GOMAXPROCS(0) {
		group.Add(1)
		go func() {
			defer group.Done()
			for range 20 {
				if conn, err := Dial(nil, "tcp", tcp, wait); err == nil {
					conn.Close()
					t.Error("an ordinary connection reached the service inside: a thread was left in its namespace")
					return
				}
				runtime.Gosched()
			}
		}()
	}
	group.Wait()
}

// otherNetwork makes a second network namespace, with a TCP service that
// sends "inside" and a UDP service that sends back what it gets, both on
// its loopback. It returns the namespace's path and the two addresses.
func otherNetwork(t *testing.T) (path, tcp, udp string) {
	type made struct {
		path, tcp, udp string
		err            error
	}
	ready := make(chan made, 1)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		// The thread is kept, and ended with the goroutine, as it is in a
		// namespace of its own from here on.
		runtime.LockOSThread()
		result := made{path: fmt.Sprintf("/proc/%d/task/%d/ns/net", os.Getpid(), unix.Gettid())}
		result.err = unix.Unshare(unix.CLONE_NEWNET)
		if result.err == nil {
			result.err = loopbackUp()
		}
		var listener net.Listener
		var packets net.PacketConn
		if result.err == nil {
			listener, result.err = net.Listen("tcp", "127.0.0.1:0")
		}
		if result.err == nil {
			packets, result.err = net.ListenPacket("udp", "127.0.0.1:0")
		}
		if result.err != nil {
			ready <- result
			return
		}
		result.tcp, result.udp = listener.Addr().String(), packets.LocalAddr().String()
		go greet(listener)
		go echo(packets)
		ready <- result
		<-stop // the namespace lasts as long as this thread
		listener.Close()
		packets.Close()
	}()
	result := <-ready
	if errors.Is(result.err, unix.EPERM) {
		t.Skipf("making the other network: %v", result.err)
	}
	if result.err != nil {
		t.Fatalf("making the other network: %v", result.err)
	}
	return result.path, result.tcp, result.udp
}

// loopbackUp turns on the loopback of the calling thread's network: a new
// namespace starts with it down.
func loopbackUp() error {
	socket, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(socket)
	request, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(socket, unix.SIOCGIFFLAGS, request); err != nil {
		return err
	}
	request.SetUint16(request.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(socket, unix.SIOCSIFFLAGS, request)
}

// greet sends "inside" to everyone who connects.
func greet(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		conn.Write([]byte("inside"))
		conn.Close()
	}
}

// echo sends every packet back.
func echo(packets net.PacketConn) {
	buffer := make([]byte, 64)
	for {
		n, from, err := packets.ReadFrom(buffer)
		if err != nil {
			return
		}
		packets.WriteTo(buffer[:n], from)
	}
}

// The namespace this program is in is recognised, and connecting through it
// is an ordinary connection, which needs no root.
func TestOurOwnNamespace(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go greet(listener)

	namespace, err := OpenNamespace("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatalf("OpenNamespace: %v", err)
	}
	defer namespace.Close()
	if !namespace.IsOurs() {
		t.Fatal("IsOurs is false for this program's own namespace")
	}
	conn, err := namespace.Dial("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	if greeting, _ := io.ReadAll(conn); string(greeting) != "inside" {
		t.Errorf("got %q", greeting)
	}
}

func TestOpenNamespaceMissing(t *testing.T) {
	if _, err := OpenNamespace("/proc/0/ns/net"); err == nil {
		t.Error("no error for a namespace that is not there")
	}
}
