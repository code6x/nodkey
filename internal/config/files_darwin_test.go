package config

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// chmodACL runs chmod(1) of macOS to change the ACL of path.
func chmodACL(t *testing.T, path string, args ...string) {
	t.Helper()
	out, err := exec.Command("/bin/chmod", append(args, path)...).CombinedOutput() //nolint:gosec,noctx // G204: the test changes its own file; a cleanup runs it after the test's context ended.
	if err != nil {
		t.Fatalf("chmod %v: %v: %s", args, err, out)
	}
}

const givesAccess = "its access control list (ACL) gives someone access"

// TestRealACL sets real ACLs. The mode of the file stays 0600, so only the
// ACL shows that someone else has access.
func TestRealACL(t *testing.T) {
	const everyoneNoDelete = "everyone deny delete"
	for _, tt := range []struct {
		name, acl string
		ok        bool
	}{
		{"no ACL", "", true},
		{"a deny entry", everyoneNoDelete, true},
		{"everyone may read", "everyone allow read", false},
		{"everyone may write", "everyone allow write", false},
		{"a user may read", "nobody allow read", false},
		{"a group may read", "group:staff allow read", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := privateTempDir(t)
			p := writeFile(t, dir, "key", "made-up key\n", 0o600)
			if tt.acl != "" {
				chmodACL(t, p, "+a", tt.acl)
				t.Cleanup(func() { chmodACL(t, p, "-N") }) // else nobody can remove the file
			}
			if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("mode %v, %v; want 0600", fi.Mode(), err)
			}
			_, private := ReadPrivateFile(p)
			_, conf := ReadConfigFile(p)
			checks := map[string]error{"ReadPrivateFile": private, "ReadConfigFile": conf,
				"CheckPrivateFile": CheckPrivateFile(p), "CheckConfigFile": CheckConfigFile(p), "CheckProgram": CheckProgram(p)}
			for name, err := range checks {
				if tt.ok && err != nil {
					t.Errorf("%s: %v", name, err)
				}
				if !tt.ok {
					checkError(t, err, p+": "+givesAccess, "made-up")
				}
			}
		})
	}
}

// TestRealDirectoryACL: a directory on the way that others can change by
// its ACL is refused, also when a symbolic link leads through it. The deny
// entry of a home directory passes.
func TestRealDirectoryACL(t *testing.T) {
	dir := privateTempDir(t)
	sub := mkdir(t, dir, "sub", 0o700)
	p := writeFile(t, sub, "key", "made-up key\n", 0o600)
	chmodACL(t, sub, "+a", "everyone deny delete")
	if err := CheckPrivateFile(p); err != nil {
		t.Errorf("a directory with a deny entry: %v", err)
	}
	link := symlink(t, p, filepath.Join(sub, "link"))
	hop := symlink(t, link, filepath.Join(dir, "hop"))
	chmodACL(t, sub, "+a", "everyone allow add_file,delete_child")
	want := sub + ": " + givesAccess
	checkError(t, CheckPrivateFile(p), want, "made-up")
	checkError(t, CheckParentDirs(filepath.Join(sub, "new")), want, "")
	checkError(t, CheckConfigFile(hop), want, "made-up")
	chmodACL(t, sub, "-N")
	if err := CheckPrivateFile(p); err != nil {
		t.Errorf("after chmod -N: %v", err)
	}
}

// TestInheritedACL: a new file gets the ACL entries of its directory, and
// chmod 0600 does not remove them. CheckOpenAccess sees them before a
// secret goes in.
func TestInheritedACL(t *testing.T) {
	dir := privateTempDir(t)
	plain, err := openFile(t, writeFile(t, dir, "plain", "", 0o600), os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckOpenAccess(plain); err != nil {
		t.Errorf("a file without an ACL: %v", err)
	}
	chmodACL(t, dir, "+a", "everyone allow read,file_inherit")
	f, err := openFile(t, writeFile(t, dir, "new", "", 0o600), os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Chmod(0o600); err != nil {
		t.Fatal(err)
	}
	checkError(t, CheckOpenAccess(f), givesAccess, "")
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := CheckOpenAccess(f); err == nil {
		t.Error("CheckOpenAccess of a closed file: got no error")
	}
}

// TestCheckPathAccess: a path through a symbolic link is the file or the
// directory behind it.
func TestCheckPathAccess(t *testing.T) {
	dir := privateTempDir(t)
	open := mkdir(t, dir, "open", 0o700)
	chmodACL(t, open, "+a", "everyone allow read,file_inherit")
	link := symlink(t, open, filepath.Join(dir, "link"))
	for _, p := range []string{open, link} {
		checkError(t, CheckPathAccess(p), givesAccess, "")
	}
	if err := CheckPathAccess(dir); err != nil {
		t.Errorf("a directory without an ACL: %v", err)
	}
	if err := CheckPathAccess(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing file: got no error")
	}
}

// TestOtherFileSystems acts as if a file were on another file system.
func TestOtherFileSystems(t *testing.T) {
	p := writeFile(t, privateTempDir(t), "key", "made-up key\n", 0o600)
	old := openFileSystem
	t.Cleanup(func() { openFileSystem = old })
	for _, tt := range []struct {
		fs   fileSystem
		want string
	}{
		{fileSystem{"apfs", true}, ""},
		{fileSystem{"hfs", true}, ""},
		{fileSystem{"apfs", false}, "is on a volume that ignores owners"},
		{fileSystem{"hfs", false}, "is on a volume that ignores owners"},
		{fileSystem{"smbfs", true}, `is on a file system of type "smbfs"`},
		{fileSystem{"nfs", true}, `is on a file system of type "nfs"`},
		{fileSystem{"msdos", true}, `is on a file system of type "msdos"`},
		{fileSystem{"exfat", true}, `is on a file system of type "exfat"`},
		{fileSystem{"macfuse", true}, `is on a file system of type "macfuse"`},
		{fileSystem{"", true}, `is on a file system of type ""`},
	} {
		openFileSystem = func(*os.File) (fileSystem, error) { return tt.fs, nil }
		_, conf := ReadConfigFile(p)
		for _, err := range []error{CheckPrivateFile(p), conf} {
			if tt.want == "" {
				if err != nil {
					t.Errorf("%+v: %v", tt.fs, err)
				}
				continue
			}
			checkError(t, err, p+": "+tt.want, "made-up")
		}
	}
	openFileSystem = func(*os.File) (fileSystem, error) { return fileSystem{}, syscall.EIO }
	checkError(t, CheckPrivateFile(p), p+": cannot read its file system: input/output error", "made-up")
}

// TestRealVolumeWithoutOwners mounts a disk image that ignores owners, as
// macOS mounts an external disk. Every file there looks like a file of the
// user, so a file and a directory on it are refused.
func TestRealVolumeWithoutOwners(t *testing.T) {
	if testing.Short() || os.Getenv("CI") == "" {
		t.Skip("it mounts a disk image; it runs only in CI")
	}
	dir := privateTempDir(t)
	image, mount := filepath.Join(dir, "disk.dmg"), mkdir(t, dir, "mount", 0o700)
	run := func(args ...string) error {
		out, err := exec.Command("/usr/bin/hdiutil", args...).CombinedOutput() //nolint:gosec,noctx // G204: fixed arguments; the detach also runs after the test's context ended.
		if err != nil {
			return errors.New(err.Error() + ": " + strings.TrimSpace(string(out)))
		}
		return nil
	}
	if err := run("create", "-quiet", "-size", "8m", "-fs", "HFS+", "-volname", "sealtaptest", image); err != nil {
		t.Fatal(err)
	}
	if err := run("attach", "-quiet", "-nobrowse", "-owners", "off", "-mountpoint", mount, image); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := run("detach", "-quiet", "-force", mount); err != nil {
			t.Error(err)
		}
	})
	p := writeFile(t, mkdir(t, mount, "keys", 0o700), "key", "made-up key\n", 0o600)
	checkError(t, CheckPrivateFile(p), "is on a volume that ignores owners", "made-up")
	checkError(t, CheckParentDirs(p), "is on a volume that ignores owners", "")
	f, err := openFile(t, p, os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	checkError(t, CheckOpenAccess(f), "is on a volume that ignores owners", "made-up")
}
