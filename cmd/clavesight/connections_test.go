package main

// A safety net for how connections are opened.
//
// Every scanner opens its connections through package connect, so that the
// caller chooses where they are made from: the host scan connects to a
// container's service from inside the container's network. A scanner that
// called package net itself would connect from this machine whatever it was
// told, and nothing else would show it. So the code is read here for such
// calls.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// directCalls are the functions and types that open a connection, or a
// socket to send from, on this machine's own network.
var directCalls = map[string][]string{
	"net":  {"Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "Dialer"},
	"tls":  {"Dial", "DialWithDialer", "Dialer"},
	"quic": {"Listen"},
	"http": {"Get", "Head", "Post", "PostForm", "DefaultClient", "DefaultTransport"},
}

func TestScannersConnectThroughConnect(t *testing.T) {
	// The folders that scan: what talks to servers, and the subjects.
	for _, folder := range []string{"../../internal/scan", "../../internal/subject"} {
		err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			files := token.NewFileSet()
			parsed, err := parser.ParseFile(files, path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(parsed, func(node ast.Node) bool {
				selector, ok := node.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if pkg, ok := selector.X.(*ast.Ident); ok {
					for _, name := range directCalls[pkg.Name] {
						if selector.Sel.Name == name {
							t.Errorf("%s uses %s.%s: open connections with package connect, by the way the scan was given",
								files.Position(selector.Pos()), pkg.Name, name)
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
