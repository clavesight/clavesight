package packages

import (
	"runtime"
	"strings"
	"testing"
)

// rpmOutput is real output of "rpm -qa --queryformat ..." from Red Hat's
// UBI 9 image (a few lines of it), with rpm's message for an unowned file.
const rpmOutput = "crypto-policies\t(none)\t20260714\t1.git65b74f7.el9\tnoarch\n" +
	"openssl-libs\t1\t3.5.9\t1.el9_9\tx86_64\n" +
	"openssl-fips-provider\t(none)\t3.0.7\t11.el9_8\tx86_64\n" +
	"file /opt/vendor/lib/libcrypto.so.1.0.0 is not owned by any package\n"

func TestParseRPMList(t *testing.T) {
	list := parseRPMList(rpmOutput, "redhat")
	if len(list) != 3 {
		t.Fatalf("got %+v", list)
	}
	libs := list[1]
	if libs.Name != "openssl-libs" || libs.FullVersion() != "1:3.5.9-1.el9_9" ||
		libs.PURL() != "pkg:rpm/redhat/openssl-libs@3.5.9-1.el9_9?arch=x86_64&epoch=1" {
		t.Errorf("openssl-libs: %+v %s %s", libs, libs.FullVersion(), libs.PURL())
	}
	if list[0].Epoch != "" || list[0].PURL() != "pkg:rpm/redhat/crypto-policies@20260714-1.git65b74f7.el9?arch=noarch" {
		t.Errorf("crypto-policies: %s", list[0].PURL())
	}
}

func TestDistroAndKnown(t *testing.T) {
	if Distro("rhel") != "redhat" || Distro("rocky") != "rocky" || Distro("unknownos") != "unknownos" {
		t.Error("Distro")
	}
	if !IsCrypto("openssl-libs") || !IsCrypto("crypto-policies") || IsCrypto("bash") {
		t.Error("IsCrypto")
	}
}

// TestRun checks run with a program every Unix-like system has, including
// that an error code is reported along with the output.
func TestRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix programs")
	}
	program := findProgram("sh")
	if program == "" {
		t.Skip("no sh in the system folders")
	}
	output, err := run(program, "-c", "echo hello; echo oops >&2; exit 1")
	if string(output) != "hello\n" || err == nil || err.Error() != "the program ended with an error code: oops" {
		t.Errorf("got %q, %v", output, err)
	}
	if findProgram("no-such-program-here") != "" {
		t.Error("found a program that does not exist")
	}
}

// TestProgramsOnlyFromSystemFolders checks that no program is run from a
// folder an ordinary account may be able to write to.
func TestProgramsOnlyFromSystemFolders(t *testing.T) {
	for _, folder := range systemFolders {
		if strings.HasPrefix(folder, "/usr/local") {
			t.Errorf("%s: a program there could be replaced by an ordinary account", folder)
		}
	}
}
