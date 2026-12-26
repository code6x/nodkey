// Package pause keeps the pause of the broker on disk (DESIGN.md section
// 8, "The pause"): one small file next to the audit log. While the file is
// there, the broker refuses every request, also after a restart. So the
// pause never depends on the audit log, which can be cut, broken or
// written by a full disk only in part.
//
// The package fails closed: when it cannot tell whether the file is
// there, or cannot read it, the broker is paused.
package pause

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Suffix is added to the path of the audit log for the path of the pause
// file, such as audit.jsonl.paused.
const Suffix = ".paused"

// newSuffix is added to the path of the pause file for the file that Write
// makes first.
const newSuffix = ".new"

// Paths returns the paths of the files that this package writes and
// removes for the audit log at auditLog. No other file of the broker may
// have one of them.
func Paths(auditLog string) []string {
	return []string{Path(auditLog), Path(auditLog) + newSuffix}
}

// maxSize is more than the length of the content of the file.
const maxSize = 512

// State says since when the broker is paused, and who paused it. Both are
// only for the texts that a person reads, and may be zero: the file itself
// is the pause.
type State struct {
	// Since is when the approver paused the broker.
	Since time.Time `json:"paused_at"`
	// By is the Telegram user ID of that approver.
	By int64 `json:"user_id"`
}

// SinceText is when the pause began, with a space before it, such as
// " since 2026-10-14 12:00:00 UTC", or "" when it is not known.
func (st State) SinceText() string {
	if st.Since.IsZero() {
		return ""
	}
	return " since " + st.Since.Local().Format("2006-01-02 15:04:05 MST")
}

// Path returns the path of the pause file of the audit log at auditLog.
func Path(auditLog string) string { return auditLog + Suffix }

// Read reports whether the pause file is at path, and what it says. When
// it cannot tell, it reports a pause. A file with other content, or that
// it cannot read, is a pause with a zero State.
func Read(path string) (State, bool) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, false
	}
	if err != nil || !fi.Mode().IsRegular() {
		return State{}, true
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: the path of the audit log of the config, with a suffix.
	if err != nil {
		return State{}, true
	}
	defer func() { _ = f.Close() }() // read only; a close error changes nothing
	var st State
	data, err := io.ReadAll(io.LimitReader(f, maxSize))
	if err != nil || json.Unmarshal(data, &st) != nil || st.By < 0 {
		return State{}, true
	}
	return st, true
}

// Exists reports whether the pause file is at path for sure.
func Exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// Write puts the pause file with st at path, and returns only when it is
// on disk. When the content cannot be written, such as on a full disk, an
// empty file does: it is a pause too.
func Write(path string, st State) error {
	data, err := json.Marshal(st)
	if err != nil {
		return errors.New("pause: cannot encode the state")
	}
	tmp := path + newSuffix
	_ = os.Remove(tmp)
	err = writeFile(tmp, append(data, '\n'))
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		// Only a file that is there for sure will do: Read also reports a
		// pause when it cannot tell.
		if _, lerr := os.Lstat(path); lerr != nil {
			if werr := writeFile(path, nil); werr != nil {
				return fmt.Errorf("pause: cannot write the pause file: %w", werr)
			}
		}
	}
	return syncDir(filepath.Dir(path))
}

// Clear removes the pause file at path, and returns only when that is on
// disk. A file that is not there is no error.
func Clear(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("pause: cannot remove the pause file: %w", err)
	}
	return syncDir(filepath.Dir(path))
}

// writeFile makes the new file path with data, mode 0600, and syncs it.
func writeFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the path of the audit log of the config, with a suffix.
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// syncDir syncs the directory dir, so that a new or removed name in it is
// on disk.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: the directory of the audit log of the config.
	if err != nil {
		return fmt.Errorf("pause: %w", err)
	}
	defer func() { _ = d.Close() }() // read only; a close error changes nothing
	if err := d.Sync(); err != nil {
		return fmt.Errorf("pause: cannot sync the directory of the pause file: %w", err)
	}
	return nil
}
