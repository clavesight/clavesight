//go:build unix

package packages

import (
	"os"
	"path/filepath"
	"testing"
)

// standIn writes a shell script that plays a package manager.
func standIn(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAPKAsksTheProgram(t *testing.T) {
	apk := &APK{distro: "alpine", program: standIn(t, `case "$1 $2" in
"list --installed") echo 'libcrypto3-3.5.10-r0 x86_64 {openssl} (Apache-2.0) [installed]';;
"info --who-owns") case "$3" in
	/usr/lib/libcrypto.so.3) echo "$3 is owned by libcrypto3-3.5.10-r0";;
	/usr/lib/other) echo "$3 is owned by py3-thing-1.2-r3";;
	*) echo 'Could not find owner package' >&2; exit 1;;
	esac;;
esac
`)}
	owner, found, err := apk.Owner("/usr/lib/libcrypto.so.3")
	if err != nil || !found || owner.Name != "libcrypto3" || owner.Version != "3.5.10" || owner.Arch != "x86_64" {
		t.Errorf("a listed owner: %+v %v %v", owner, found, err)
	}
	// An owner the list does not have is still named, from what was said.
	owner, found, err = apk.Owner("/usr/lib/other")
	if err != nil || !found || owner.Name != "py3-thing" || owner.Release != "r3" {
		t.Errorf("an unlisted owner: %+v %v %v", owner, found, err)
	}
	if _, found, err := apk.Owner("/opt/by-hand"); found || err != nil {
		t.Errorf("a file of no package: %v %v", found, err)
	}
}

func TestPkgAsksTheProgram(t *testing.T) {
	pkg := &Pkg{program: standIn(t, `case "$1" in
query) printf 'openssl35\t3.5.9\tFreeBSD:15:amd64\n';;
which) if [ "$3" = /usr/local/lib/libssl.so ]; then echo openssl35-3.5.9; else exit 1; fi;;
esac
`)}
	owner, found, err := pkg.Owner("/usr/local/lib/libssl.so")
	if err != nil || !found || owner.Name != "openssl35" || owner.Arch != "amd64" {
		t.Errorf("an owner: %+v %v %v", owner, found, err)
	}
	if _, found, err := pkg.Owner("/usr/lib/libssl.so"); found || err != nil {
		t.Errorf("a base system file: %v %v", found, err)
	}
	if pkg.BaseSystemNote("/usr/lib/libssl.so") == "" || pkg.BaseSystemNote("/opt/x") != "" {
		t.Error("the base system note is on the wrong files")
	}
}

// TestProgramThatCannotRun: a failure to ask is an error, not "no owner".
func TestProgramThatCannotRun(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	if _, _, err := (&APK{program: missing}).Owner("/x"); err == nil {
		t.Error("apk: no error")
	}
	if _, _, err := (&Pkg{program: missing}).Owner("/x"); err == nil {
		t.Error("pkg: no error")
	}
}
