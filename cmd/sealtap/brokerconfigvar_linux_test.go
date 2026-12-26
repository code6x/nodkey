package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"sealtap.dev/sealtap/internal/client"
)

// TestBrokerCommandsIgnoreTheClientConfigVar: sealtap broker check and
// sealtap broker reload work with a SEALTAP_CONFIG that no client could
// use. The child process of sealtap broker gets one in every broker test
// (brokerEnv.start), and every trial of sealtap try too (tryEnv.env).
func TestBrokerCommandsIgnoreTheClientConfigVar(t *testing.T) { // not parallel: it sets SEALTAP_CONFIG
	t.Setenv(client.ConfigVar, "not/absolute/client.toml")
	t.Setenv(client.OldConfigVar, "not/absolute/old.toml")
	e := startListening(t, brokerOptions{})
	e.stderr.wait(t, lineListening)
	code, out, errOut := runCheck(t, "--config", e.cfgPath, "--credentials", filepath.Join(e.dir, "creds"))
	if code != exitOK || errOut != "" {
		t.Errorf("broker check: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	code, out, errOut = runReload(e)
	if code != exitOK || errOut != "" {
		t.Errorf("broker reload: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// TestOnlyClientCommandsChooseTheConfig: in cmd/sealtap, only the client
// part of sealtap doctor calls client.ChooseConfig or names
// client.ConfigVar or client.OldConfigVar; no file has the text
// SEALTAP_CONFIG or NODKEY_CONFIG. So sealtap broker,
// broker check, broker reload, doctor broker and try never read it. The
// other client commands choose their config in package client.
func TestOnlyClientCommandsChooseTheConfig(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				for _, name := range []string{client.ConfigVar, client.OldConfigVar} {
					if strings.Contains(n.Value, name) && path != "doctor.go" {
						t.Errorf("%s has the text %s", path, name)
					}
				}
			case *ast.FuncDecl:
				if path == "doctor.go" && n.Name.Name == "chooseDoctorConfig" {
					return false // the client part of sealtap doctor
				}
			case *ast.SelectorExpr:
				if pkg, ok := n.X.(*ast.Ident); ok && pkg.Name == "client" &&
					(n.Sel.Name == "ChooseConfig" || n.Sel.Name == "ConfigVar" || n.Sel.Name == "OldConfigVar") {
					t.Errorf("%s uses client.%s outside of chooseDoctorConfig", path, n.Sel.Name)
				}
			}
			return true
		})
	}
}
