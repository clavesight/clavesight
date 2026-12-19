package linking

import (
	"path/filepath"
	"strings"
	"testing"
)

// What a library's users take from it, and what is needed at all.
func TestUsersImport(t *testing.T) {
	root := longTempDir(t)
	lib := filepath.Join(root, "usr/lib")
	botan := filepath.Join(lib, "libbotan-3.so.7")
	writeELF(t, botan, false, false, "")
	writeELFImports(t, filepath.Join(root, "usr/bin/vault"), true, false, "",
		[]string{"_ZN5Botan10system_rngEv"}, "libbotan-3.so.7")
	isTLS := func(symbol string) bool { return strings.Contains(symbol, "5Botan3TLS") }

	scan := func() *Graph {
		g := New(root, []string{lib}, isCrypto)
		for _, program := range []string{"usr/bin/vault", "usr/bin/server", "usr/bin/windows.exe"} {
			g.Add(filepath.Join(root, program))
		}
		g.Finish()
		return g
	}

	g := scan()
	if imports, known := g.UsersImport(botan, isTLS); imports || !known {
		t.Errorf("cryptography only: imports %v, known %v", imports, known)
	}
	if imports, known := g.UsersImport(filepath.Join(lib, "libnobody.so"), isTLS); imports || known {
		t.Errorf("a library nothing names: imports %v, known %v", imports, known)
	}
	if !g.Needed(func(name string) bool { return name == "libbotan-3.so.7" }) ||
		g.Needed(func(name string) bool { return name == "libmbedtls.so.21" }) {
		t.Error("Needed is wrong")
	}

	writeELFImports(t, filepath.Join(root, "usr/bin/server"), true, false, "",
		[]string{"_ZN5Botan3TLS6ServerC1Ev"}, "libbotan-3.so.7")
	if imports, known := scan().UsersImport(botan, isTLS); !imports || !known {
		t.Errorf("with a TLS server: imports %v, known %v", imports, known)
	}
}

// A user whose symbols cannot be read leaves the question open.
func TestUsersImportUnreadable(t *testing.T) {
	root := longTempDir(t)
	lib := filepath.Join(root, "usr/lib")
	botan := filepath.Join(lib, "libbotan-3.so.7")
	writeELF(t, botan, false, false, "")
	writeELF(t, filepath.Join(root, "usr/bin/stripped"), true, false, "", "libbotan-3.so.7") // no symbol table
	g := New(root, []string{lib}, isCrypto)
	g.Add(filepath.Join(root, "usr/bin/stripped"))
	g.Finish()
	if imports, known := g.UsersImport(botan, func(string) bool { return true }); imports || known {
		t.Errorf("imports %v, known %v", imports, known)
	}
}
