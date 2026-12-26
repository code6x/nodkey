//go:build linux && (amd64 || arm64)

package client

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"unsafe"

	"github.com/code6x/nodkey/internal/api"
)

// Linux numbers that the syscall package of Go does not have.
const (
	mfdCloexec      = 0x1
	mfdAllowSealing = 0x2
	mfdNoexecSeal   = 0x8 // Linux 6.3

	fAddSeals   = 1033
	fSealSeal   = 0x1
	fSealShrink = 0x2
	fSealGrow   = 0x4
	fSealWrite  = 0x8
	// allSeals: nobody can change the content, the size or the seals.
	allSeals = fSealSeal | fSealShrink | fSealGrow | fSealWrite
)

// minMemFD is the lowest number of the file descriptor of a memFile. A
// shell script often uses the numbers 3 to 9 itself, and bash the first
// free ones from 10 on, so a low number could be closed or used again
// before the command reads the file.
const minMemFD = 100

// memFile is a file in memory (memfd_create). It has no name in any
// directory. Only a process that has its file descriptor, or that may read
// /proc/PID/fd of such a process, can read it. That is more than for a
// variable: each program that the command starts has it, also with an empty
// environment or as another user (THREAT-MODEL.md T65). The kernel frees it
// when the last file descriptor of it is closed, also after SIGKILL or a
// crash.
type memFile struct {
	f *os.File
	// path opens the file in the command, and in each process that has
	// the file descriptor from it: /proc/self/fd/N.
	path string
}

// newMemFile makes an empty file in memory, and checks that its path works
// in this process (/proc must be mounted), and that the longest value fits.
func newMemFile() (*memFile, error) {
	fd, err := memfdCreate()
	if err != nil {
		return nil, fmt.Errorf("memfd_create: %w", err)
	}
	high, err := fcntl(fd, syscall.F_DUPFD_CLOEXEC, minMemFD)
	_ = syscall.Close(int(fd))
	if err != nil {
		return nil, fmt.Errorf("no file descriptor from %d on is free (ulimit -n): %w", minMemFD, err)
	}
	m := &memFile{f: os.NewFile(high, "memfd"), path: "/proc/self/fd/" + strconv.FormatUint(uint64(high), 10)}
	if err := m.check(); err != nil {
		m.close()
		return nil, err
	}
	return m, nil
}

// check sets the mode of the file, and checks that the path names it and
// that the longest value fits.
func (m *memFile) check() error {
	// Some tools refuse a key file that others can read.
	if err := m.f.Chmod(0o400); err != nil {
		return errors.New("cannot set the mode of the file")
	}
	own, err := m.f.Stat()
	if err != nil {
		return errors.New("cannot look at the file")
	}
	byPath, err := os.Stat(m.path)
	if err != nil || !os.SameFile(own, byPath) {
		return errors.New("/proc/self/fd does not work here; is /proc mounted?")
	}
	// The file size limit is also for a file in memory. Find it here, not
	// at the write after the approval. The file stays empty.
	if err := m.f.Truncate(api.MaxValue); errors.Is(err, syscall.EFBIG) {
		return fmt.Errorf("the file size limit (ulimit -f) is under %d KiB, the longest value; raise this limit",
			api.MaxValue>>10)
	} else if err != nil {
		return errors.New("cannot set the size of the file")
	}
	if err := m.f.Truncate(0); err != nil {
		return errors.New("cannot set the size of the file")
	}
	return nil
}

// fill writes value, and seals the file: from then on, nobody can change
// it. The offset stays 0, for a command that reads the file descriptor.
func (m *memFile) fill(value []byte) error {
	if _, err := m.f.WriteAt(value, 0); err != nil {
		return errors.New(errText(err))
	}
	if _, err := fcntl(m.f.Fd(), fAddSeals, allSeals); err != nil {
		return fmt.Errorf("cannot seal the file: %w", err)
	}
	return nil
}

// inherit clears the close-on-exec flag, so the next command gets the file
// descriptor with the same number.
func (m *memFile) inherit() error {
	_, err := fcntl(m.f.Fd(), syscall.F_SETFD, 0)
	return err
}

func (m *memFile) close() { _ = m.f.Close() }

// memfdCreate makes the file in memory. The file is never executable where
// the kernel knows that flag; an older kernel answers EINVAL.
func memfdCreate() (uintptr, error) {
	name := [...]byte{'n', 'o', 'd', 'k', 'e', 'y', 0}                                 // /proc shows it: never the name of a secret
	fd, _, errno := syscall.Syscall(sysMemfdCreate, uintptr(unsafe.Pointer(&name[0])), //nolint:gosec // G103: the C string of memfd_create(2).
		mfdCloexec|mfdAllowSealing|mfdNoexecSeal, 0)
	if errno == syscall.EINVAL {
		fd, _, errno = syscall.Syscall(sysMemfdCreate, uintptr(unsafe.Pointer(&name[0])), //nolint:gosec // G103: as above.
			mfdCloexec|mfdAllowSealing, 0)
	}
	if errno != 0 {
		return 0, errno
	}
	return fd, nil
}

func fcntl(fd uintptr, cmd int, arg uintptr) (uintptr, error) {
	for {
		r, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, uintptr(cmd), arg)
		switch errno {
		case 0:
			return r, nil
		case syscall.EINTR:
			continue
		}
		return 0, errno
	}
}
