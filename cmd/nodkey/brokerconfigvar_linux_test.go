package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/code6x/nodkey/internal/client"
)

// TestBrokerCommandsIgnoreTheClientConfigVar: nodkey broker check and
// nodkey broker reload work with a NODKEY_CONFIG that no client could
// use. The child process of nodkey broker gets one in every broker test
// (brokerEnv.start), and every trial of nodkey try too (tryEnv.env).
func TestBrokerCommandsIgnoreTheClientConfigVar(t *testing.T) { // not parallel: it sets NODKEY_CONFIG
	t.Setenv(client.ConfigVar, "not/absolute/client.toml")
	e := startListening(t, brokerOptions{})
	e.stderr.wait(t, lineListening)
	e.waitReloadStatus(t)
	code, out, errOut := runCheck(t, "--config", e.cfgPath, "--credentials", filepath.Join(e.dir, "creds"))
	if code != exitOK || errOut != "" {
		t.Errorf("broker check: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	code, out, errOut = runReload(e)
	if code != exitOK || errOut != "" {
		t.Errorf("broker reload: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// TestOnlyClientCommandsChooseTheConfig: in cmd/nodkey, only the client
// part of nodkey doctor calls client.ChooseConfig or names
// client.ConfigVar; no file has the text NODKEY_CONFIG. So nodkey broker,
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
				if strings.Contains(n.Value, "NODKEY_CONFIG") && path != "doctor.go" {
					t.Errorf("%s has the text NODKEY_CONFIG", path)
				}
			case *ast.FuncDecl:
				if path == "doctor.go" && n.Name.Name == "chooseDoctorConfig" {
					return false // the client part of nodkey doctor
				}
			case *ast.SelectorExpr:
				if pkg, ok := n.X.(*ast.Ident); ok && pkg.Name == "client" &&
					(n.Sel.Name == "ChooseConfig" || n.Sel.Name == "ConfigVar") {
					t.Errorf("%s uses client.%s outside of chooseDoctorConfig", path, n.Sel.Name)
				}
			}
			return true
		})
	}
}
