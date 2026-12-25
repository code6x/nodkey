package pause

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestWriteReadClear: the file keeps the state, mode 0600, and Clear ends
// the pause. Writing over a pause and clearing no pause are no errors.
func TestWriteReadClear(t *testing.T) {
	path := Path(filepath.Join(t.TempDir(), "audit.jsonl"))
	if !strings.HasSuffix(path, "audit.jsonl.paused") {
		t.Fatalf("Path = %q", path)
	}
	if st, on := Read(path); on || st != (State{}) {
		t.Fatalf("Read with no file = %+v, %v", st, on)
	}
	if err := Clear(path); err != nil {
		t.Errorf("Clear with no file: %v", err)
	}
	for by := int64(1); by <= 2; by++ {
		want := State{Since: time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC), By: by}
		if err := Write(path, want); err != nil {
			t.Fatal(err)
		}
		if st, on := Read(path); !on || st != want {
			t.Errorf("Read = %+v, %v; want %+v, true", st, on, want)
		}
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("Stat = %v, %v; want mode 0600", fi, err)
	}
	if err := Clear(path); err != nil {
		t.Fatal(err)
	}
	if _, on := Read(path); on {
		t.Error("paused after Clear")
	}
	if left, err := os.ReadDir(filepath.Dir(path)); err != nil || len(left) != 0 {
		t.Errorf("files left: %v, %v", left, err)
	}
}

// TestReadFailsClosed: whatever is at the path, and every case in which
// Read cannot tell, is a pause with a zero State.
func TestReadFailsClosed(t *testing.T) {
	put := func(content string) func(*testing.T, string) {
		return func(t *testing.T, path string) {
			t.Helper()
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, setup := range map[string]func(*testing.T, string){
		"empty":           put(""),
		"not JSON":        put("resumed\n"),
		"a bad user":      put(`{"paused_at":"2026-10-14T12:00:00Z","user_id":-5}`),
		"a bad time":      put(`{"paused_at":"noon","user_id":5}`),
		"longer than max": put(`{"user_id":5` + strings.Repeat(" ", maxSize) + "}"),
		"a directory": func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"a dangling symlink": func(t *testing.T, path string) {
			if err := os.Symlink(path+".gone", path); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl.paused")
			setup(t, path)
			if st, on := Read(path); !on || st != (State{}) {
				t.Errorf("Read = %+v, %v; want a pause with a zero State", st, on)
			}
		})
	}
	t.Run("a parent that is no directory", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "file")
		put("x")(t, file)
		if _, on := Read(filepath.Join(file, "audit.jsonl.paused")); !on {
			t.Error("no pause")
		}
	})
}

// TestWriteCannotTell: when no file can be made, and it cannot be told
// whether one is there, Write gives an error, though Read says paused.
func TestWriteCannotTell(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may search every directory")
	}
	dir := filepath.Join(t.TempDir(), "log")
	if err := os.Mkdir(dir, 0o400); err != nil { // it can be listed, but not searched
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.jsonl.paused")
	if _, on := Read(path); !on {
		t.Error("Read says not paused")
	}
	if err := Write(path, State{By: 5}); err == nil {
		t.Error("Write gave no error, and no file is there")
	}
}

// TestWriteWithoutTheContent: when the content cannot be written, an empty
// file pauses too. When there can be no file, Write says so.
func TestWriteWithoutTheContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl.paused")
	// A directory that is not empty is at the name of the temporary file.
	if err := os.MkdirAll(filepath.Join(path+".new", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, State{By: 5}); err != nil {
		t.Fatal(err)
	}
	if st, on := Read(path); !on || st != (State{}) {
		t.Errorf("Read = %+v, %v; want a pause with a zero State", st, on)
	}
	if err := Write(filepath.Join(t.TempDir(), "gone", "audit.jsonl.paused"), State{}); err == nil {
		t.Error("Write in a missing directory gave no error")
	}
}
