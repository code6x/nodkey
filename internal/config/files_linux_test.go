package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestCheckPrivateFileWithACL sets a real POSIX ACL on a file, like the one
// systemd puts on a credential, and checks that the group bits it shows in
// the mode do not count as group access.
func TestCheckPrivateFileWithACL(t *testing.T) {
	self, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		acl   []byte
		group os.FileMode // the group bits that the ACL mask gives the mode
		want  string      // "" means no error
	}{
		{name: "read for the user that runs sealtap", acl: systemdACL(self, 0), group: 0o040},
		{name: "read for another user", acl: aclBytes(aclVersion,
			aclEntry{aclUserObj, 4, noID}, aclEntry{aclUser, 4, self + 1}, aclEntry{aclGroupObj, 0, noID},
			aclEntry{aclMask, 4, noID}, aclEntry{aclOther, 0, noID}),
			group: 0o040, want: "gives user ID"},
		{name: "read for the owning group", acl: systemdACL(self, 4), group: 0o040, want: "gives a group access"},
		{name: "read for another user, turned off by the mask", acl: aclBytes(aclVersion,
			aclEntry{aclUserObj, 4, noID}, aclEntry{aclUser, 4, self + 1}, aclEntry{aclGroupObj, 0, noID},
			aclEntry{aclMask, 0, noID}, aclEntry{aclOther, 0, noID}),
			group: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := writeFile(t, privateTempDir(t), "credential", "made-up token\n", 0o400)
			err := syscall.Setxattr(p, "system.posix_acl_access", tt.acl, 0)
			if errors.Is(err, syscall.EOPNOTSUPP) {
				t.Skip("the file system of the test directory does not support ACLs")
			}
			if err != nil {
				t.Fatalf("setting the ACL: %v", err)
			}
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if perm := fi.Mode().Perm(); perm&0o070 != tt.group {
				t.Fatalf("mode = %04o, want group bits %04o from the ACL mask", perm, tt.group)
			}
			err = CheckPrivateFile(p)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("CheckPrivateFile: %v", err)
				}
				return
			}
			checkError(t, err, tt.want, "made-up")
		})
	}
}

func TestCheckFileSystemType(t *testing.T) {
	// Only these local file systems are allowed. overlayfs and ecryptfs are
	// layers over another file system; the kernel checks the file you name.
	allowed := map[string]uint32{
		"ext2, ext3 and ext4": 0xEF53, "xfs": 0x58465342, "btrfs": 0x9123683E, "zfs": 0x2FC12FC1,
		"tmpfs": 0x01021994, "ramfs": 0x858458F6, "f2fs": 0xF2F52010, "bcachefs": 0xCA451A4E,
		"overlayfs": 0x794C7630, "ecryptfs": 0xF15F,
	}
	for name, magic := range allowed {
		if err := checkFileSystemType(magic); err != nil {
			t.Errorf("%s (%#x): %v", name, magic, err)
		}
	}
	// Everything else is refused: network and cluster file systems, FUSE,
	// and file systems that sealtap does not know. The error names a type
	// that sealtap has a name for, and gives the number of any other.
	const after = " where the mode bits may not show who can read it; keep it on a local file system: " +
		"ext2, ext3, ext4, xfs, btrfs, zfs, tmpfs, ramfs, f2fs, bcachefs, overlayfs or ecryptfs"
	named := map[uint32]string{
		0x6969: "nfs", 0x517B: "smb", 0xFF534D42: "cifs", 0xFE534D42: "smb2", 0x01021997: "9p",
		0x5346414F: "afs", 0x6B414653: "afs", 0x00C36400: "ceph", 0x65735546: "fuse", 0x73757245: "coda",
		0x7461636F: "ocfs2", 0x01161970: "gfs2", 0x00C0FFEE: "hostfs", 0x0BD00BD0: "lustre",
		0x20030528: "orangefs", 0x47504653: "gpfs", 0x786F4256: "vboxsf", 0x19830326: "beegfs",
		0x4D44: "vfat", 0x2011BAB0: "exfat",
	}
	for magic, name := range named {
		// A name, never the number.
		checkError(t, checkFileSystemType(magic), "is on a file system of type "+name+","+after, "0x")
	}
	if len(refusedFileSystems) != len(named) {
		t.Errorf("refusedFileSystems has %d names, the test knows %d", len(refusedFileSystems), len(named))
	}
	for magic := range refusedFileSystems {
		if _, ok := named[magic]; !ok {
			t.Errorf("refusedFileSystems names %#x, which this test does not check", magic)
		}
	}
	// squashfs, the number 0 and all bits set have no name here.
	for _, magic := range []uint32{0x73717368, 0, 0xFFFFFFFF} {
		checkError(t, checkFileSystemType(magic), fmt.Sprintf("is on a file system of unknown type %#x,", magic)+after, "")
	}
	// The open file of a test is on a local file system, also when the
	// temporary directory is on overlayfs, as in many containers.
	f, err := openFile(t, writeFile(t, t.TempDir(), "local", "x", 0o600), os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkFileSystem(f); err != nil {
		t.Errorf("checkFileSystem on the test directory: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	// A file that cannot be checked is refused.
	if err := checkFileSystem(f); err == nil {
		t.Error("checkFileSystem on a closed file: got no error")
	}
}

// TestCheckPrivateFileOnOtherFileSystem acts as if the file were on another
// file system, such as NFS or FUSE: tests cannot mount one.
func TestCheckPrivateFileOnOtherFileSystem(t *testing.T) {
	p := writeFile(t, privateTempDir(t), "token", "made-up token\n", 0o600)
	old := fileSystemType
	t.Cleanup(func() { fileSystemType = old })
	// NFS, CIFS, SMB2, 9p, Ceph, FUSE, Lustre, and a type with no name.
	for magic, kind := range map[uint32]string{
		0x6969: "of type nfs", 0xFF534D42: "of type cifs", 0xFE534D42: "of type smb2", 0x01021997: "of type 9p",
		0x00C36400: "of type ceph", 0x65735546: "of type fuse", 0x0BD00BD0: "of type lustre",
		0x12345678: "of unknown type 0x12345678",
	} {
		fileSystemType = func(*os.File) (uint32, error) { return magic, nil }
		want := p + ": is on a file system " + kind + ", where the mode bits may not show who can read it"
		checkError(t, CheckPrivateFile(p), want, "made-up")
		got, err := ReadPrivateFile(p)
		checkError(t, err, want, "made-up")
		if got != nil {
			t.Errorf("ReadPrivateFile returned data with the error")
		}
	}
	// A local file system on the list passes; so do overlayfs and ecryptfs.
	for name, magic := range map[string]uint32{"zfs": zfsMagic, "overlayfs": overlayfsMagic, "ecryptfs": ecryptfsMagic} {
		fileSystemType = func(*os.File) (uint32, error) { return magic, nil }
		if err := CheckPrivateFile(p); err != nil {
			t.Errorf("CheckPrivateFile on %s: %v", name, err)
		}
		if got, err := ReadPrivateFile(p); err != nil || string(got) != "made-up token\n" {
			t.Errorf("ReadPrivateFile on %s: %d bytes, %v; want the file content", name, len(got), err)
		}
	}
	// An error while asking for the file system is an error too.
	fileSystemType = func(*os.File) (uint32, error) { return 0, syscall.EIO }
	checkError(t, CheckPrivateFile(p), p+": input/output error", "made-up")
	// Config files may be on any file system: only who can write counts.
	fileSystemType = func(*os.File) (uint32, error) { return 0x6969, nil }
	if _, err := ReadConfigFile(writeFile(t, filepath.Dir(p), "config", "made-up\n", 0o644)); err != nil {
		t.Errorf("ReadConfigFile: %v", err)
	}
}

// TestFileACL reads ACLs with fgetxattr(2). An error while reading must be
// an error, never "no ACL": with no ACL, the group bits count as the
// group's own rights.
func TestFileACL(t *testing.T) {
	self, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	dir := privateTempDir(t)
	open := func(t *testing.T, p string) *os.File {
		t.Helper()
		f, err := openFile(t, p, os.O_RDONLY)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}

	plain := open(t, writeFile(t, dir, "plain", "made-up\n", 0o600))
	if acl, err := fileACL(plain); acl != nil || err != nil {
		t.Errorf("fileACL of a file without an ACL = %v, %v; want nil, nil", acl, err)
	}

	p := writeFile(t, dir, "with-acl", "made-up\n", 0o400)
	want := systemdACL(self, 0)
	switch err := syscall.Setxattr(p, "system.posix_acl_access", want, 0); {
	case errors.Is(err, syscall.EOPNOTSUPP):
		t.Log("the file system of the test directory does not support ACLs")
	case err != nil:
		t.Fatalf("setting the ACL: %v", err)
	default:
		if got, err := fileACL(open(t, p)); err != nil || !bytes.Equal(got, want) {
			t.Errorf("fileACL = %v, %v; want %v", got, err, want)
		}
	}

	closed := open(t, writeFile(t, dir, "closed", "made-up\n", 0o640))
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if acl, err := fileACL(closed); err == nil {
		t.Errorf("fileACL of a closed file = %v, nil; want an error", acl)
	}
	buf := make([]byte, 64)
	if _, err := fgetxattr(^uintptr(0), "system.posix_acl_access", buf); !errors.Is(err, syscall.EBADF) {
		t.Errorf("fgetxattr with a bad file descriptor: %v, want EBADF", err)
	}
	if _, err := fgetxattr(0, "system.posix_acl_access", nil); !errors.Is(err, syscall.ERANGE) {
		t.Errorf("fgetxattr with no buffer: %v, want ERANGE", err)
	}
	if _, err := fgetxattr(0, "system.\x00", buf); err == nil {
		t.Error("fgetxattr with a NUL in the name: got no error")
	}
}
