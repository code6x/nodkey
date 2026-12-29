package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// macOS (DESIGN.md section 22). The owner and the mode bits mean the same
// as on Linux, with two differences: the mode does not show an ACL, and a
// volume can ignore owners. So checkOpenAccess and checkPathAccess look at
// both, for each file and each directory on the way to it.

// fileSystem is what sealtap asks about the file system of a file.
type fileSystem struct {
	kind   string // such as "apfs"
	owners bool   // it is not mounted with "Ignore ownership on this volume"
}

// openFileSystem returns the file system of the open file f. It is a
// variable only so that a test can act as if the file were on another one.
var openFileSystem = func(f *os.File) (fileSystem, error) {
	var st unix.Statfs_t
	if err := control(f, func(fd uintptr) error { return unix.Fstatfs(int(fd), &st) }); err != nil {
		return fileSystem{}, err
	}
	return toFileSystem(&st), nil
}

func toFileSystem(st *unix.Statfs_t) fileSystem {
	return fileSystem{kind: unix.ByteSliceToString(st.Fstypename[:]), owners: st.Flags&unix.MNT_IGNORE_OWNERSHIP == 0}
}

// checkFileSystemKind allows only the local file systems of macOS where the
// owner, the mode bits and the ACL show who can use a file. On a volume that
// ignores owners, each file looks like a file of the user who asks.
func checkFileSystemKind(s fileSystem) error {
	switch {
	case s.kind != "apfs" && s.kind != "hfs":
		return fmt.Errorf("is on a file system of type %s, where the mode bits may not show who can use it; "+
			"keep it on a local file system: apfs or hfs", strconv.Quote(s.kind))
	case !s.owners:
		return errors.New("is on a volume that ignores owners, so every user of this Mac can use it; " +
			"keep it on the disk of the system")
	}
	return nil
}

// checkFileSystem refuses an open file on another file system.
func checkFileSystem(f *os.File) error {
	s, err := openFileSystem(f)
	if err != nil {
		return errAccess("file system", err)
	}
	return checkFileSystemKind(s)
}

// errAccess is the error when macOS does not say what sealtap asked.
func errAccess(what string, err error) error {
	return fmt.Errorf("cannot read its %s: %w; keep it on the disk of the system, in a directory that you can read", what, err)
}

// fileACL fails: macOS has no POSIX ACL that could explain the group bits
// of a file, so those are always the rights of its group.
func fileACL(*os.File) ([]byte, error) { return nil, errors.ErrUnsupported }

// attrList is struct attrlist of getattrlist(2).
type attrList struct {
	bitmapCount uint16
	_           uint16
	common      uint32
	volume      uint32
	directory   uint32
	file        uint32
	fork        uint32
}

// Numbers of sys/attr.h.
const (
	attrBitMapCount   = 5
	attrReturnedAttrs = 0x80000000 // ATTR_CMN_RETURNED_ATTRS
	fsoptNoFollow     = 0x1        // FSOPT_NOFOLLOW
	fsoptFullSize     = 0x4        // FSOPT_REPORT_FULLSIZE: the length of the whole answer, also when it is cut
)

// attrBufSize is larger than the largest ACL: 128 entries of 24 bytes.
const attrBufSize = 8 << 10

// aclRequest asks for the ACL.
func aclRequest() *attrList {
	return &attrList{bitmapCount: attrBitMapCount, common: attrReturnedAttrs | macSecurityAttr}
}

// checkOpenAccess checks the file system and the ACL of the open file f.
// The syscall package has no wrapper for fgetattrlist(2) and getattrlist(2),
// and neither has golang.org/x/sys/unix.
func checkOpenAccess(f *os.File) error {
	if err := checkFileSystem(f); err != nil {
		return err
	}
	buf := make([]byte, attrBufSize)
	if err := control(f, func(fd uintptr) error {
		//nolint:gosec // G103: fgetattrlist(2) needs pointers to the request and the buffer.
		if _, _, errno := syscall.Syscall6(syscall.SYS_FGETATTRLIST, fd, uintptr(unsafe.Pointer(aclRequest())),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), fsoptFullSize, 0); errno != 0 {
			return errno
		}
		return nil
	}); err != nil {
		return errAccess("access control list (ACL)", err)
	}
	return checkMacACL(buf)
}

// checkPathAccess checks the file system and the ACL of the directory or
// the program at path, which walkPath found: no part of path is a symbolic
// link, and nobody else can change the directories above it.
func checkPathAccess(path string) error {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return errAccess("file system", err)
	}
	if err := checkFileSystemKind(toFileSystem(&st)); err != nil {
		return err
	}
	name, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	buf := make([]byte, attrBufSize)
	//nolint:gosec // G103: getattrlist(2) needs pointers to the path, the request and the buffer.
	if _, _, errno := syscall.Syscall6(syscall.SYS_GETATTRLIST, uintptr(unsafe.Pointer(name)),
		uintptr(unsafe.Pointer(aclRequest())), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		fsoptNoFollow|fsoptFullSize, 0); errno != 0 {
		return errAccess("access control list (ACL)", errno)
	}
	return checkMacACL(buf)
}

// checkWayAccess checks the directories on the way to path.
func checkWayAccess(path string) error { return CheckParentDirs(path) }
