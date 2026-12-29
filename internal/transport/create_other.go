//go:build !linux && !darwin

package transport

import (
	"errors"
	"os"
)

// sealtap keygen runs on Linux and macOS (DESIGN.md section 22). Elsewhere it
// fails closed: it makes no file.
func createKeyFile(string) (*os.File, error) {
	return nil, errors.New("sealtap keygen runs on Linux and macOS only")
}
