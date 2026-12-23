//go:build unix

package packages

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// dpkgStandIn plays dpkg-query: it lists two packages, owns files under
// /usr/lib as Debian does, and writes each run into a file.
func dpkgStandIn(t *testing.T) (d *Dpkg, runs func() []string) {
	log := filepath.Join(t.TempDir(), "log")
	program := standIn(t, `echo "$*" >> `+log+`
case "$1" in
-W) printf 'ii \tlibssl3t64\t3.5.10-1\tamd64\nii \tlibssl3t64\t3.5.10-1\ti386\nii \tdash\t0.5-1\tamd64\n';;
-S) shift; code=0
  for f in "$@"; do case "$f" in
    /usr/lib/libcrypto.so.3) echo "libssl3t64:i386: $f";;
    /lib/old.so) echo "dash: $f";;
    /bin/sh) echo "diversion by dash from: $f"; echo "diversion by dash to: $f.distrib"; echo "removed, dash: $f";;
    '/opt/\[x\]') echo "dash: /opt/[x]";;
    *) echo "dpkg-query: no path found matching pattern $f" >&2; code=1;;
  esac; done; exit $code;;
esac
`)
	return &Dpkg{program: program, distro: "debian"}, func() []string {
		data, _ := os.ReadFile(log)
		os.Remove(log)
		return strings.Split(strings.TrimSpace(string(data)), "\n")
	}
}

func TestDpkgAsksTheProgram(t *testing.T) {
	files := map[string]string{ // file: its owner and architecture
		"/usr/lib/libcrypto.so.3": "libssl3t64 i386",
		"/lib/libcrypto.so.3":     "libssl3t64 i386", // the other name of a merged /usr
		"/usr/lib/old.so":         "dash amd64",
		"/bin/sh":                 "dash amd64", // the first owner is not installed
		"/opt/[x]":                "dash amd64",
		"/opt/by-hand":            "",
		"/usr/lib/by-hand":        "",
	}
	paths := []string{}
	for path := range files {
		paths = append(paths, path)
	}
	check := func(d *Dpkg, how string) {
		t.Helper()
		for path, want := range files {
			owner, found, err := d.Owner(path)
			if got := strings.TrimSpace(owner.Name + " " + owner.Arch); err != nil || got != want || found != (want != "") {
				t.Errorf("%s, %s: %q %v %v", how, path, got, found, err)
			}
		}
	}
	d, _ := dpkgStandIn(t)
	check(d, "one at a time")
	d, runs := dpkgStandIn(t)
	d.Prefetch(paths)
	if got := runs(); len(got) != 1 {
		t.Errorf("asked together: %d runs", len(got))
	}
	check(d, "together")
	if got := runs(); len(got) != 1 || !strings.HasPrefix(got[0], "-W") {
		t.Errorf("after asking together only the list is needed: %v", got)
	}

	// Many files take several runs, and none is left out.
	d, runs = dpkgStandIn(t)
	many := []string{}
	for range dpkgBatch { // each has a second name, so there are two batches
		many = append(many, "/usr/lib/by-hand")
	}
	d.Prefetch(append(many, "/usr/lib/libcrypto.so.3"))
	if got := runs(); len(got) != 3 {
		t.Errorf("%d runs", len(got))
	}
	if owner, found, _ := d.Owner("/usr/lib/libcrypto.so.3"); !found || owner.Name != "libssl3t64" {
		t.Errorf("the last of many: %+v", owner)
	}

	missing := &Dpkg{program: filepath.Join(t.TempDir(), "missing")}
	missing.Prefetch(paths)
	if len(missing.fetched) != 0 {
		t.Error("a run that failed settles nothing")
	}
	if _, _, err := missing.Owner("/x"); err == nil {
		t.Error("no error")
	}
	missing.installed = map[string]Package{}
	if _, _, err := missing.Owner("/x"); err == nil {
		t.Error("no error, with the list read")
	}
}

func TestRPMAsksTheProgram(t *testing.T) {
	r := &RPM{distro: "redhat", program: standIn(t, `case "$1 $2" in
"-qa "*) printf 'openssl-libs\t1\t3.5.9\t1.el9_9\tx86_64\nbash\t(none)\t5.1\t9.el9\tx86_64\n';;
"-qf "*) case "$4" in
  /usr/lib64/libcrypto.so.3) printf 'openssl-libs\t1\t3.5.9\t1.el9_9\tx86_64\n';;
  /opt/by-hand) echo "file $4 is not owned by any package"; exit 1;;
  /odd) echo "nothing useful";;
  *) echo "error: file $4: No such file or directory" >&2; exit 1;;
  esac;;
"-q gpg-pubkey") printf 'KEY\n';;
esac
`)}
	list, err := r.Installed()
	if err != nil || len(list) != 2 || list[0].Epoch != "1" || list[1].Epoch != "" || list[0].Distro != "redhat" {
		t.Errorf("list: %+v %v", list, err)
	}
	if owner, found, err := r.Owner("/usr/lib64/libcrypto.so.3"); err != nil || !found || owner.FullVersion() != "1:3.5.9-1.el9_9" {
		t.Errorf("owner: %+v %v %v", owner, found, err)
	}
	for _, path := range []string{"/opt/by-hand", "/odd"} {
		if _, found, err := r.Owner(path); found || err != nil {
			t.Errorf("%s: %v %v", path, found, err)
		}
	}
	if _, found, err := r.Owner("/gone"); found || err == nil || !strings.Contains(err.Error(), "No such file") {
		t.Errorf("a file that is gone: %v %v", found, err)
	}
	if keys, err := r.ImportedKeys(); err != nil || string(keys) != "KEY\n" {
		t.Errorf("keys: %q %v", keys, err)
	}
	missing := &RPM{program: filepath.Join(t.TempDir(), "missing")}
	if _, err := missing.Installed(); err == nil {
		t.Error("no error for a program that cannot run")
	}
	if _, err := missing.ImportedKeys(); err == nil {
		t.Error("no error for keys that cannot be asked for")
	}
}

// useFolder has programs looked for in one folder of stand-ins.
func useFolder(t *testing.T, scripts map[string]string) {
	t.Helper()
	folder := t.TempDir()
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(folder, name), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	before := systemFolders
	systemFolders = []string{filepath.Join(folder, "none"), folder}
	t.Cleanup(func() { systemFolders = before })
}

// rpm 6 keeps the imported keys apart from its packages.
func TestKeysOfRPM6(t *testing.T) {
	r := &RPM{program: standIn(t, "echo 'package gpg-pubkey is not installed'; exit 1")}
	useFolder(t, map[string]string{"rpmkeys": `[ "$1" = --export ] && echo NEWKEY`})
	if keys, err := r.ImportedKeys(); err != nil || string(keys) != "NEWKEY\n" {
		t.Errorf("%q %v", keys, err)
	}
	useFolder(t, map[string]string{"rpmkeys": "echo half; exit 1"})
	if keys, err := r.ImportedKeys(); err != nil || len(keys) != 0 {
		t.Errorf("an rpmkeys without --export: %q %v", keys, err)
	}
	useFolder(t, nil)
	if keys, err := r.ImportedKeys(); err != nil || len(keys) != 0 {
		t.Errorf("no rpmkeys: %q %v", keys, err)
	}
}

// The package manager with the most packages is the system's.
func TestFindManager(t *testing.T) {
	if runtime.GOOS == "darwin" {
		if manager, _, _ := FindManager("macos"); manager != nil {
			t.Error("none is looked for on macOS")
		}
		return
	}
	if isProgram(realPkg) {
		t.Skip("this machine's own pkg would be asked too")
	}
	const (
		rpm1  = `printf 'a\t1\t1\t1\tnoarch\n'`
		dpkg2 = `printf 'ii \ta\t1\tall\nii \tb\t1\tall\n'`
		apk1  = `echo 'a-1-r0 x86_64 {a} (x) [installed]'`
	)
	for _, test := range []struct {
		scripts  map[string]string
		want     string
		problems int
	}{
		{map[string]string{"rpm": rpm1, "dpkg-query": dpkg2, "apk": apk1}, "dpkg 2", 0},
		{map[string]string{"rpm": rpm1, "dpkg-query": "exit 0"}, "rpm 1", 0},
		{map[string]string{"apk": apk1}, "apk 1", 0},
		{map[string]string{"rpm": "echo broken >&2; exit 1", "dpkg-query": dpkg2}, "dpkg 2", 0},
		{map[string]string{"rpm": "echo broken >&2; exit 1"}, "", 1},
		{nil, "", 0},
	} {
		useFolder(t, test.scripts)
		manager, installed, problems := FindManager("debian")
		got := ""
		if manager != nil {
			got = manager.Name() + " " + string(rune('0'+len(installed)))
		}
		if got != test.want || len(problems) != test.problems {
			t.Errorf("%v: %q %v", test.scripts, got, problems)
		}
	}
}

// Only a file that can be run is a program.
func TestIsProgram(t *testing.T) {
	folder := t.TempDir()
	file := filepath.Join(folder, "file")
	os.WriteFile(file, nil, 0o644)
	if isProgram(file) || isProgram(folder) || isProgram(filepath.Join(folder, "gone")) {
		t.Error("not programs")
	}
	os.Chmod(file, 0o700)
	if !isProgram(file) {
		t.Error("a program")
	}
}

// Programs are run in English, without the caller's settings.
func TestRunEnvironment(t *testing.T) {
	t.Setenv("SECRET", "x")
	output, err := run(standIn(t, `echo "$LC_ALL|$SECRET|$PATH|$1"`), "a b; c")
	if err != nil || string(output) != "C||/usr/bin:/bin:/usr/sbin:/sbin|a b; c\n" {
		t.Errorf("%q %v", output, err)
	}
}

func TestAPKNames(t *testing.T) {
	for text, want := range map[string]string{
		"py3-cryptography-44.0.0-r0": "py3-cryptography 44.0.0 r0", "a-1-r12": "a 1 r12", "a-1": "", "a-b-r0": "", "a-1-0": "", "a--r0": "",
	} {
		name, version, release, ok := splitAPKNameVersion(text)
		if got := strings.TrimSpace(name + " " + version + " " + release); got != want || ok != (want != "") {
			t.Errorf("%s: %q %v", text, got, ok)
		}
	}
	if list := parseAPKList("WARNING: x\na-1-r0 x86_64 {a} (b)\nbad x86 [installed]\nb-2-r1 x86_64 {b} (c) [installed]\n", "alpine"); len(list) != 1 || list[0].Name != "b" {
		t.Errorf("%+v", list)
	}
}
